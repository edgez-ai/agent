package accesscontrol

import (
	"net/http"
	"slices"
)

func (p Policy) canManageSettings(actor string) bool {
	return p.RemoteEnabled && p.ManagementPrincipal != "" && p.ManagementPrincipal == actor
}

func (p Policy) allowsBackground(permission string) bool {
	return p.RemoteEnabled && slices.Contains(p.BackgroundPermissions, permission) &&
		(permission == "inspect" || permission == "logs" || !p.PauseBackground)
}

type managementSettings struct {
	Revision        uint64   `json:"revision"`
	RemoteReadOnly  bool     `json:"remoteReadOnly"`
	PauseBackground bool     `json:"pauseBackground"`
	CanEdit         bool     `json:"canEdit"`
	CanEditGrants   bool     `json:"canEditGrants"`
	Grants          *[]Grant `json:"grants,omitempty"`
}

// cloudManagement is reached over the signed Edge tunnel. The editable subset
// keeps changes to trust and permission delegation on the local port.
func (e *Engine) cloudManagement(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	claims, err := e.authenticateLocked(r)
	p := e.policy
	isAdmin := p.canManageSettings(claims.Actor) || p.allows(claims, "admin")
	canEdit := !p.RemoteReadOnly && isAdmin
	allowed := err == nil && (p.allows(claims, "inspect") || isAdmin) &&
		(r.Method == http.MethodGet || (r.Method == http.MethodPut && canEdit))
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
	if r.Method == http.MethodPut {
		var update struct {
			Revision        uint64   `json:"revision"`
			RemoteReadOnly  *bool    `json:"remoteReadOnly"`
			PauseBackground *bool    `json:"pauseBackground"`
			Grants          *[]Grant `json:"grants"`
		}
		if !decodeSmall(w, r, &update) {
			return
		}
		if update.RemoteReadOnly != nil && (!*update.RemoteReadOnly || update.PauseBackground != nil || update.Grants != nil) {
			http.Error(w, "remote read-only can only be disabled locally", http.StatusForbidden)
			return
		}
		if update.RemoteReadOnly == nil && update.PauseBackground == nil && update.Grants == nil {
			http.Error(w, "no settings supplied", http.StatusBadRequest)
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
		}
		if update.PauseBackground != nil {
			p.PauseBackground = *update.PauseBackground
		}
		if update.RemoteReadOnly != nil {
			p.RemoteReadOnly = true
		}
		if err := e.updateAs(p, "cloud-management:"+claims.Actor); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		p = e.Policy()
		isAdmin = p.canManageSettings(claims.Actor) || p.allows(claims, "admin")
		canEdit = !p.RemoteReadOnly && isAdmin
	}
	w.Header().Set("Cache-Control", "no-store")
	settings := managementSettings{
		Revision: p.Revision, RemoteReadOnly: p.RemoteReadOnly, PauseBackground: p.PauseBackground,
		CanEdit: canEdit, CanEditGrants: canEdit && p.AllowCloudPolicyEdits,
	}
	if p.AllowCloudPolicyEdits && isAdmin {
		grants := append([]Grant{}, p.Grants...)
		settings.Grants = &grants
	}
	jsonReply(w, settings)
}
