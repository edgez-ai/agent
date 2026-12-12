package accesscontrol

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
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
	Revision                         uint64            `json:"revision"`
	PauseBackground                  bool              `json:"pauseBackground"`
	CanEdit                          bool              `json:"canEdit"`
	CanEditGrants                    bool              `json:"canEditGrants"`
	AuthenticatorEnrollmentSupported bool              `json:"authenticatorEnrollmentSupported"`
	AuthenticatorConfigured          bool              `json:"authenticatorConfigured"`
	Grants                           *[]Grant          `json:"grants,omitempty"`
	BackgroundPermissions            *[]string         `json:"backgroundPermissions,omitempty"`
	CloudOnly                        bool              `json:"cloudOnly,omitempty"`
	Bindings                         *[]bindingSummary `json:"bindings,omitempty"`
	ProxyEndpoints                   *[]Endpoint       `json:"proxyEndpoints,omitempty"`
}

type bindingSummary struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`
	BasePath string `json:"basePath"`
	Public   bool   `json:"public"`
	Project  string `json:"project"`
	Workload string `json:"workload"`
	Status   string `json:"status"`
}

type bindingDecision struct {
	ID      string `json:"id"`
	Approve *bool  `json:"approve"`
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
			Revision              uint64           `json:"revision"`
			PauseBackground       *bool            `json:"pauseBackground"`
			Grants                *[]Grant         `json:"grants"`
			BackgroundPermissions *[]string        `json:"backgroundPermissions"`
			LocalLoginCode        string           `json:"localLoginCode"`
			Administrator         string           `json:"administrator"`
			DeviceOTP             string           `json:"deviceOTP"`
			AuthenticatorSetup    string           `json:"authenticatorSetup"`
			EnrollmentID          string           `json:"enrollmentId"`
			DeviceLabel           string           `json:"deviceLabel"`
			BindingDecision       *bindingDecision `json:"bindingDecision"`
			ProxyEndpoints        *[]Endpoint      `json:"proxyEndpoints"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&update) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid Agent settings", http.StatusBadRequest)
			return
		}
		if !appwriteAdministratorPattern.MatchString(update.Administrator) {
			http.Error(w, "missing Appwrite administrator", http.StatusBadRequest)
			return
		}
		changes := 0
		for _, selected := range []bool{update.PauseBackground != nil, update.Grants != nil, update.BackgroundPermissions != nil, update.BindingDecision != nil, update.ProxyEndpoints != nil} {
			if selected {
				changes++
			}
		}
		if update.AuthenticatorSetup != "" {
			if update.LocalLoginCode != "" || changes != 0 {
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
				if e.cloudOnly || !localLoginCodePattern.MatchString(update.LocalLoginCode) || changes != 0 {
					http.Error(w, "invalid local sign-in request", http.StatusBadRequest)
					return
				}
				e.approveLocalLogin(w, update.LocalLoginCode, update.Administrator, claims.Actor, update.DeviceOTP)
				return
			}
			if changes != 1 {
				http.Error(w, "provide one setting to update", http.StatusBadRequest)
				return
			}
			if update.Revision != p.Revision {
				http.Error(w, "reload changed policy", http.StatusConflict)
				return
			}
			p.Endpoints = slices.Clone(p.Endpoints)
			switch {
			case update.Grants != nil:
				if !e.cloudOnly && !p.AllowCloudPolicyEdits {
					http.Error(w, "grant editing is controlled by local policy", http.StatusForbidden)
					return
				}
				p.Grants = *update.Grants
			case update.BackgroundPermissions != nil:
				if !e.cloudOnly {
					http.Error(w, "cloud editing of background permissions is unavailable", http.StatusForbidden)
					return
				}
				p.BackgroundPermissions = *update.BackgroundPermissions
			case update.PauseBackground != nil:
				p.PauseBackground = *update.PauseBackground
			case update.BindingDecision != nil:
				if !e.cloudOnly || update.BindingDecision.Approve == nil || !identifier.MatchString(update.BindingDecision.ID) {
					http.Error(w, "invalid domain approval", http.StatusBadRequest)
					return
				}
				e.mu.Lock()
				bindings, err := e.bindingListLocked()
				e.mu.Unlock()
				if err != nil {
					http.Error(w, "binding store unavailable", http.StatusServiceUnavailable)
					return
				}
				index := slices.IndexFunc(bindings, func(b Binding) bool { return b.ID == update.BindingDecision.ID })
				if index < 0 {
					http.NotFound(w, r)
					return
				}
				binding := bindings[index]
				p.Endpoints = slices.DeleteFunc(p.Endpoints, func(ep Endpoint) bool { return ep.ID == binding.ID })
				if *update.BindingDecision.Approve {
					p.Endpoints = append(p.Endpoints, binding.Endpoint)
				}
			case update.ProxyEndpoints != nil:
				if !e.cloudOnly {
					http.Error(w, "cloud proxy editing is unavailable", http.StatusForbidden)
					return
				}
				existing := make(map[string]Endpoint, len(p.Endpoints))
				for _, endpoint := range p.Endpoints {
					existing[endpoint.ID] = endpoint
				}
				for _, endpoint := range *update.ProxyEndpoints {
					// Cloud cannot introduce a direct host destination. Existing
					// host routes can be retained or removed during migration.
					if endpoint.Binding != nil || endpoint.Container == nil && !reflect.DeepEqual(existing[endpoint.ID], endpoint) {
						http.Error(w, "use a Compose service for new or edited proxy endpoints", http.StatusBadRequest)
						return
					}
				}
				p.Endpoints = slices.DeleteFunc(p.Endpoints, func(ep Endpoint) bool { return ep.Binding == nil })
				p.Endpoints = append(p.Endpoints, (*update.ProxyEndpoints)...)
			}
			if err := p.Validate(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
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
		CanEdit: canEdit, CanEditGrants: canEdit && (e.cloudOnly || p.AllowCloudPolicyEdits), CloudOnly: e.cloudOnly}
	if settings.CanEditGrants {
		grants := append([]Grant{}, p.Grants...)
		settings.Grants = &grants
	}
	if e.cloudOnly && canEdit {
		permissions := append([]string{}, p.BackgroundPermissions...)
		settings.BackgroundPermissions = &permissions
		e.mu.Lock()
		bindings, err := e.bindingListLocked()
		summary := make([]bindingSummary, 0, len(bindings))
		for _, b := range bindings {
			summary = append(summary, bindingSummary{
				ID: b.ID, Domain: b.Domain, BasePath: b.BasePath, Public: b.Public,
				Project: b.Project, Workload: b.Workload, Status: e.bindingStatusLocked(b).Status,
			})
		}
		e.mu.Unlock()
		if err != nil {
			http.Error(w, "binding store unavailable", http.StatusServiceUnavailable)
			return
		}
		settings.Bindings = &summary
		endpoints := []Endpoint{}
		for _, endpoint := range p.Endpoints {
			if endpoint.Binding == nil {
				endpoints = append(endpoints, endpoint)
			}
		}
		settings.ProxyEndpoints = &endpoints
	}
	jsonReply(w, settings)
}
