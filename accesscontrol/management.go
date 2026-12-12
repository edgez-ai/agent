package accesscontrol

import (
	"net/http"
	"regexp"
	"slices"
)

var deviceOTPDigits = regexp.MustCompile(`^[0-9]{6}$`)
var localLoginCodePattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var appwriteAdministratorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,35}$`)

func (p Policy) canManageSettings(actor string) bool {
	return p.RemoteEnabled && p.ManagementPrincipal != "" && p.ManagementPrincipal == actor
}

func (p Policy) allowsBackground(permission string) bool {
	return p.RemoteEnabled && slices.Contains(p.BackgroundPermissions, permission) &&
		(permission == "inspect" || permission == "logs" || !p.PauseBackground)
}

type managementSettings struct {
	Revision                         uint64   `json:"revision"`
	PauseBackground                  bool     `json:"pauseBackground"`
	CanEdit                          bool     `json:"canEdit"`
	CanEditGrants                    bool     `json:"canEditGrants"`
	AuthenticatorEnrollmentSupported bool     `json:"authenticatorEnrollmentSupported"`
	AuthenticatorConfigured          bool     `json:"authenticatorConfigured"`
	Grants                           *[]Grant `json:"grants,omitempty"`
}

func (e *Engine) cloudManagement(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	claims, err := e.authenticateLocked(r)
	p := e.policy
	canEdit := p.canManageSettings(claims.Actor)
	allowed := err == nil && (canEdit || (r.Method == http.MethodGet && p.allows(claims, "inspect"))) &&
		(r.Method == http.MethodGet || r.Method == http.MethodPut)
	if !allowed {
		actor := claims.Actor
		if err != nil {
			actor = "unverified"
		}
		err = e.recordLocked(Audit{Actor: actor, Action: "management." + r.Method, Target: "remote-settings", Decision: "deny", Status: 403})
	}
	e.mu.Unlock()
	if !allowed {
		if err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "remote management denied by local policy", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPut {
		var update struct {
			Revision           uint64   `json:"revision"`
			PauseBackground    *bool    `json:"pauseBackground"`
			Grants             *[]Grant `json:"grants"`
			LocalLoginCode     string   `json:"localLoginCode"`
			Administrator      string   `json:"administrator"`
			DeviceOTP          string   `json:"deviceOTP"`
			AuthenticatorSetup string   `json:"authenticatorSetup"`
			EnrollmentID       string   `json:"enrollmentId"`
			DeviceLabel        string   `json:"deviceLabel"`
		}
		if !decodeSmall(w, r, &update) {
			return
		}
		if !appwriteAdministratorPattern.MatchString(update.Administrator) {
			http.Error(w, "missing Appwrite administrator", http.StatusBadRequest)
			return
		}
		if update.AuthenticatorSetup != "" {
			if update.LocalLoginCode != "" || update.PauseBackground != nil || update.Grants != nil {
				http.Error(w, "provide only the Authenticator setup fields", http.StatusBadRequest)
				return
			}
			if !e.enrollFromConsole(w, update.AuthenticatorSetup, update.EnrollmentID, update.DeviceLabel, update.DeviceOTP, "appwrite:"+update.Administrator, claims.Actor) {
				return
			}
		} else {
			if !deviceOTPDigits.MatchString(update.DeviceOTP) {
				http.Error(w, "enter the Authenticator code for this device", http.StatusBadRequest)
				return
			}
			if update.LocalLoginCode != "" {
				if !localLoginCodePattern.MatchString(update.LocalLoginCode) || update.PauseBackground != nil || update.Grants != nil {
					http.Error(w, "invalid local sign-in request", http.StatusBadRequest)
					return
				}
				e.approveLocalLogin(w, update.LocalLoginCode, update.Administrator, claims.Actor, update.DeviceOTP)
				return
			}
			if (update.PauseBackground == nil) == (update.Grants == nil) {
				http.Error(w, "provide one setting to update", http.StatusBadRequest)
				return
			}
			if update.Revision != p.Revision {
				http.Error(w, "reload changed policy", http.StatusConflict)
				return
			}
			if update.Grants != nil {
				if !p.AllowCloudPolicyEdits {
					http.Error(w, "grant editing is controlled by local policy", http.StatusForbidden)
					return
				}
				p.Grants = *update.Grants
			} else {
				p.PauseBackground = *update.PauseBackground
			}
			actor := "appwrite:" + update.Administrator
			e.mu.Lock()
			verified := e.consumeDeviceOTPLocked(w, update.DeviceOTP, actor)
			e.mu.Unlock()
			if !verified {
				return
			}
			if err := e.updateAs(p, actor); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			p = e.Policy()
			canEdit = p.canManageSettings(claims.Actor)
		}
	}
	configured, err := e.deviceAuthenticatorStatus()
	if err != nil {
		http.Error(w, "device authenticator unavailable", http.StatusServiceUnavailable)
		return
	}
	settings := managementSettings{AuthenticatorEnrollmentSupported: true, AuthenticatorConfigured: configured, Revision: p.Revision, PauseBackground: p.PauseBackground,
		CanEdit: canEdit, CanEditGrants: canEdit && p.AllowCloudPolicyEdits}
	if settings.CanEditGrants {
		grants := append([]Grant{}, p.Grants...)
		settings.Grants = &grants
	}
	jsonReply(w, settings)
}
