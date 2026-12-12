package accesscontrol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const deviceAuthenticatorFile = "device-authenticator.json"

var deviceSecretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

type deviceEnrollment struct {
	id       string
	actor    string
	secret   string
	expires  time.Time
	failures int
}

type deviceAuthenticator struct {
	Secret      string `json:"secret"`
	LastCounter int64  `json:"lastCounter"`
}

func (e *Engine) deviceAuthenticatorLocked() (deviceAuthenticator, error) {
	var state deviceAuthenticator
	data, err := os.ReadFile(filepath.Join(e.dir, deviceAuthenticatorFile))
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	return state, err
}

func (e *Engine) saveDeviceAuthenticatorLocked(state deviceAuthenticator) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return atomicPrivateFile(e.dir, deviceAuthenticatorFile, data)
}

func (e *Engine) deviceAuthenticatorStatus() (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.deviceAuthenticatorLocked()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Only the device recovery credential can provision or reset the seed.
func (e *Engine) configureDeviceAuthenticator(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.Method == http.MethodDelete {
		event := Audit{Actor: "local-admin", Action: "device.authenticator.reset", Target: "local-ui", Decision: "allow"}
		if err := e.recordLocked(event); err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := os.Remove(filepath.Join(e.dir, deviceAuthenticatorFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
			return
		}
		clear(e.localLogins)
		clear(e.localSessions)
		e.deviceEnrollment = deviceEnrollment{}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, err := e.deviceAuthenticatorLocked(); err == nil {
		http.Error(w, "device authenticator already enrolled", http.StatusConflict)
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return
	}
	var seed [20]byte
	if _, err := rand.Read(seed[:]); err != nil {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return
	}
	secret := deviceSecretEncoding.EncodeToString(seed[:])
	if err := e.recordLocked(Audit{Actor: "local-admin", Action: "device.authenticator.enroll", Target: "local-ui", Decision: "allow"}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := e.saveDeviceAuthenticatorLocked(deviceAuthenticator{Secret: secret}); err != nil {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return
	}
	clear(e.localLogins)
	clear(e.localSessions)
	label := r.URL.Query().Get("label")
	if !appwriteAdministratorPattern.MatchString(label) {
		label = e.audience
	}
	e.deviceEnrollment = deviceEnrollment{}
	jsonReply(w, map[string]string{"secret": secret, "uri": deviceEnrollmentURI(label, secret)})
}

func deviceEnrollmentURI(label, secret string) string {
	query := url.Values{"secret": {secret}, "issuer": {"EdgeZ"}}
	return "otpauth://totp/" + url.PathEscape("EdgeZ:"+label) + "?" + query.Encode()
}

// The Console receives only a pending seed. The Agent persists it after verification.
func (e *Engine) enrollFromConsole(w http.ResponseWriter, stage, id, label, otp, actor, principal string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.policy.canManageSettings(principal) {
		http.Error(w, "remote management denied by local policy", http.StatusForbidden)
		return false
	}
	_, err := e.deviceAuthenticatorLocked()
	if err == nil {
		http.Error(w, "device authenticator already enrolled", http.StatusConflict)
		return false
	}
	if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return false
	}
	now := time.Now()
	pending := e.deviceEnrollment
	switch stage {
	case "start":
		if id != "" || otp != "" || !appwriteAdministratorPattern.MatchString(label) {
			http.Error(w, "invalid Authenticator setup request", http.StatusBadRequest)
			return false
		}
		if now.Before(pending.expires) && pending.actor != actor {
			http.Error(w, "another administrator is enrolling this device", http.StatusConflict)
			return false
		}
		var seed [20]byte
		if _, err := rand.Read(seed[:]); err != nil {
			http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
			return false
		}
		pending = deviceEnrollment{id: randomSecret(), actor: actor, secret: deviceSecretEncoding.EncodeToString(seed[:]), expires: now.Add(5 * time.Minute)}
		if err := e.recordLocked(Audit{Actor: actor, Action: "device.authenticator.start", Target: "remote-settings", Decision: "allow"}); err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return false
		}
		e.deviceEnrollment = pending
		jsonReply(w, map[string]any{"enrollmentId": pending.id, "uri": deviceEnrollmentURI(label, pending.secret), "expiresAt": pending.expires})
		return false
	case "confirm":
		if label != "" || !deviceOTPDigits.MatchString(otp) || !now.Before(pending.expires) || pending.actor != actor || pending.id != id {
			http.Error(w, "Authenticator setup expired or invalid", http.StatusBadRequest)
			return false
		}
		seed, err := deviceSecretEncoding.DecodeString(pending.secret)
		if err != nil {
			http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
			return false
		}
		matched := verifyDeviceOTP(seed, now.Unix()/30, 0, otp)
		if matched == 0 {
			e.deviceEnrollment.failures++
			if e.deviceEnrollment.failures >= 6 {
				e.deviceEnrollment = deviceEnrollment{}
			}
			_ = e.recordLocked(Audit{Actor: actor, Action: "device.authenticator.enroll", Target: "remote-settings", Decision: "deny", Status: http.StatusForbidden})
			http.Error(w, "invalid Authenticator code for this setup", http.StatusForbidden)
			return false
		}
		if err := e.recordLocked(Audit{Actor: actor, Action: "device.authenticator.enroll", Target: "remote-settings", Decision: "allow"}); err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return false
		}
		if err := e.saveDeviceAuthenticatorLocked(deviceAuthenticator{Secret: pending.secret, LastCounter: matched}); err != nil {
			http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
			return false
		}
		e.deviceEnrollment = deviceEnrollment{}
		return true
	default:
		http.Error(w, "invalid Authenticator setup request", http.StatusBadRequest)
		return false
	}
}

func deviceOTP(seed []byte, counter int64) string {
	var counterBytes [8]byte
	binary.BigEndian.PutUint64(counterBytes[:], uint64(counter))
	mac := hmac.New(sha1.New, seed)
	_, _ = mac.Write(counterBytes[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000)
}

func verifyDeviceOTP(seed []byte, counter, last int64, code string) int64 {
	for candidate := counter - 1; candidate <= counter+1; candidate++ {
		if candidate > last && subtle.ConstantTimeCompare([]byte(deviceOTP(seed, candidate)), []byte(code)) == 1 {
			return candidate
		}
	}
	return 0
}

func (e *Engine) consumeDeviceOTPLocked(w http.ResponseWriter, code, actor string) bool {
	state, err := e.deviceAuthenticatorLocked()
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "set up the Authenticator for this Agent on its local management port", http.StatusPreconditionRequired)
		return false
	}
	seed, decodeErr := deviceSecretEncoding.DecodeString(state.Secret)
	if err != nil || decodeErr != nil || len(seed) != 20 {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return false
	}
	now := time.Now()
	if now.Sub(e.deviceOTPWindow.start) >= time.Minute {
		e.deviceOTPWindow = window{start: now}
	}
	if e.deviceOTPWindow.count >= 6 {
		http.Error(w, "too many Authenticator attempts for this device", http.StatusTooManyRequests)
		return false
	}
	if matched := verifyDeviceOTP(seed, now.Unix()/30, state.LastCounter, code); matched != 0 {
		state.LastCounter = matched
		if err := e.saveDeviceAuthenticatorLocked(state); err != nil {
			http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
			return false
		}
		e.deviceOTPWindow.count = 0
		return true
	}
	e.deviceOTPWindow.count++
	if err := e.recordLocked(Audit{Actor: actor, Action: "device.authenticator.verify", Target: "local-ui", Decision: "deny", Status: http.StatusForbidden}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return false
	}
	http.Error(w, "invalid or already used Authenticator code for this device", http.StatusForbidden)
	return false
}
