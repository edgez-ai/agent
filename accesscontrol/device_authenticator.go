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
	query := url.Values{"secret": {secret}, "issuer": {"EdgeZ"}}
	label := r.URL.Query().Get("label")
	if !appwriteAdministratorPattern.MatchString(label) {
		label = e.audience
	}
	uri := "otpauth://totp/" + url.PathEscape("EdgeZ:"+label) + "?" + query.Encode()
	jsonReply(w, map[string]string{"secret": secret, "uri": uri})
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
	counter := now.Unix() / 30
	for candidate := counter - 1; candidate <= counter+1; candidate++ {
		if candidate > state.LastCounter && subtle.ConstantTimeCompare([]byte(deviceOTP(seed, candidate)), []byte(code)) == 1 {
			state.LastCounter = candidate
			if err := e.saveDeviceAuthenticatorLocked(state); err != nil {
				http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
				return false
			}
			e.deviceOTPWindow.count = 0
			return true
		}
	}
	e.deviceOTPWindow.count++
	if err := e.recordLocked(Audit{Actor: actor, Action: "device.authenticator.verify", Target: "local-ui", Decision: "deny", Status: http.StatusForbidden}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return false
	}
	http.Error(w, "invalid or already used Authenticator code for this device", http.StatusForbidden)
	return false
}
