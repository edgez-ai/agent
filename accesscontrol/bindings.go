package accesscontrol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// Binding is immutable. A changed domain, origin, access mode or security rule
// produces a new ID and therefore requires a new local approval.
type Binding struct {
	ID       string   `json:"id"`
	Domain   string   `json:"domain"`
	BasePath string   `json:"basePath"`
	Public   bool     `json:"public"`
	Project  string   `json:"project"`
	Workload string   `json:"workload"`
	Endpoint Endpoint `json:"endpoint"`
	Status   string   `json:"status,omitempty"`
}

var bindingDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)

func (b Binding) validate() error {
	if !bindingDomain.MatchString(b.Domain) || !strings.Contains(b.Domain, ".") || strings.Contains(b.Domain, "..") || !safePath(b.BasePath) || strings.ContainsAny(b.BasePath, "?%#\\") || b.Project == "" || len(b.Project) > 128 || b.Workload == "" || len(b.Workload) > 128 {
		return errors.New("invalid binding metadata")
	}
	p := Policy{Endpoints: []Endpoint{b.Endpoint}}
	if err := p.Validate(); err != nil {
		return err
	}
	if b.Endpoint.Binding == nil || b.Endpoint.Binding.Domain != b.Domain || b.Endpoint.Binding.Public != b.Public || b.Endpoint.Binding.BasePath != b.BasePath {
		return errors.New("binding identity mismatch")
	}
	if !b.Endpoint.Enabled || !b.Endpoint.RequireHTTPS {
		return errors.New("domain bindings require HTTPS")
	}
	return nil
}

func (e *Engine) bindingListLocked() ([]Binding, error) {
	data, err := os.ReadFile(filepath.Join(e.dir, "bindings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return []Binding{}, nil
	}
	if err != nil {
		return nil, err
	}
	var bindings []Binding
	err = json.Unmarshal(data, &bindings)
	return bindings, err
}
func (e *Engine) saveBindingsLocked(bindings []Binding) error {
	data, err := json.Marshal(bindings)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(e.dir, ".bindings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(e.dir, "bindings.json"))
}
func (e *Engine) bindingStatusLocked(b Binding) Binding {
	b.Status = "pending"
	for _, ep := range e.policy.Endpoints {
		// The approved target/exposure is immutable, but the local owner can
		// tighten HTTP methods, paths, networks and limits without cloud consent.
		if ep.ID == b.ID && ep.Enabled && ep.Upstream == b.Endpoint.Upstream && reflect.DeepEqual(ep.Binding, b.Endpoint.Binding) && reflect.DeepEqual(ep.Container, b.Endpoint.Container) && reflect.DeepEqual(ep.Principals, b.Endpoint.Principals) {
			b.Status = "approved"
			break
		}
	}
	return b
}

func (e *Engine) bindingCloud(w http.ResponseWriter, r *http.Request) {
	var data []byte
	if r.Method == "POST" {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
		var err error
		data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		_ = controller.SetReadDeadline(time.Time{})
		if err != nil {
			http.Error(w, "proposal too large or unreadable", 413)
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.authenticateLocked(r)
	if err != nil || !e.policy.RemoteEnabled || !e.policy.allows(c, "inspect") {
		actor := c.Actor
		if err != nil {
			actor = "unverified"
		}
		if auditErr := e.recordLocked(Audit{Actor: actor, Action: "binding.propose", Target: "domain-request", Decision: "deny", Status: 403}); auditErr != nil {
			http.Error(w, "audit unavailable", 503)
			return
		}
		http.Error(w, "binding proposal denied", 403)
		return
	}
	bindings, err := e.bindingListLocked()
	if err != nil {
		http.Error(w, "binding store unavailable", 503)
		return
	}
	if r.Method == "GET" {
		for _, b := range bindings {
			if b.ID == r.URL.Query().Get("id") && len(b.Endpoint.Principals) == 1 && b.Endpoint.Principals[0] == c.Actor {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(e.bindingStatusLocked(b))
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method denied", 405)
		return
	}
	hash := sha256.Sum256(data)
	if hex.EncodeToString(hash[:]) != r.URL.Query().Get("digest") {
		http.Error(w, "proposal digest mismatch", 400)
		return
	}
	var b Binding
	if json.Unmarshal(data, &b) != nil || b.validate() != nil || b.Status != "" || len(b.Endpoint.Redirects) != 0 {
		http.Error(w, "invalid binding", 400)
		return
	}
	// Canonical ID covers the complete proposal, including the domain and public mode.
	b.ID = ""
	b.Endpoint.ID = "proposal"
	canonical, _ := json.Marshal(b)
	identity := sha256.Sum256(canonical)
	b.ID = "binding_" + hex.EncodeToString(identity[:24])
	b.Endpoint.ID = b.ID
	if len(b.Endpoint.Principals) != 1 || b.Endpoint.Principals[0] != c.Actor {
		http.Error(w, "proposal principal mismatch", 403)
		return
	}
	for _, existing := range bindings {
		if existing.ID == b.ID {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(e.bindingStatusLocked(existing))
			return
		}
	}
	if len(bindings) >= 100 {
		http.Error(w, "local binding capacity reached", 429)
		return
	}
	if err = e.recordLocked(Audit{Actor: c.Actor, Action: "binding.propose", Target: b.Domain, Decision: "pending"}); err != nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	if err = e.saveBindingsLocked(append(bindings, b)); err != nil {
		http.Error(w, "binding store unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(202)
	_ = json.NewEncoder(w).Encode(e.bindingStatusLocked(b))
}

func (e *Engine) bindingAdmin(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	bindings, err := e.bindingListLocked()
	if err == nil {
		for i := range bindings {
			bindings[i] = e.bindingStatusLocked(bindings[i])
		}
	}
	e.mu.Unlock()
	if err != nil {
		http.Error(w, "binding store unavailable", 503)
		return
	}
	if r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(bindings)
		return
	}
	if r.Method != "PUT" && r.Method != "DELETE" {
		http.Error(w, "method denied", 405)
		return
	}
	var decision struct {
		ID       string `json:"id"`
		Approve  bool   `json:"approve"`
		Revision uint64 `json:"revision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&decision) != nil {
		http.Error(w, "invalid decision", 400)
		return
	}
	if r.Method == "DELETE" {
		decision.Approve = false
	}
	for _, b := range bindings {
		if b.ID == decision.ID {
			p := e.Policy()
			if p.Revision != decision.Revision {
				http.Error(w, "reload changed policy", 409)
				return
			}
			endpoints := p.Endpoints[:0]
			for _, ep := range p.Endpoints {
				if ep.ID != b.ID {
					endpoints = append(endpoints, ep)
				}
			}
			p.Endpoints = endpoints
			if decision.Approve {
				p.Endpoints = append(p.Endpoints, b.Endpoint)
			}
			action := "binding.revoke"
			if decision.Approve {
				action = "binding.approve"
			}
			if err = e.record(Audit{Actor: adminActor(r), Action: action, Target: b.Domain, Decision: "begin"}); err != nil {
				http.Error(w, "audit unavailable", 503)
				return
			}
			if err = e.updateAs(p, adminActor(r)); err != nil {
				http.Error(w, err.Error(), 409)
				return
			}
			if r.Method == "DELETE" {
				e.mu.Lock()
				current, readErr := e.bindingListLocked()
				if readErr == nil {
					remaining := current[:0]
					for _, entry := range current {
						if entry.ID != b.ID {
							remaining = append(remaining, entry)
						}
					}
					readErr = e.saveBindingsLocked(remaining)
				}
				e.mu.Unlock()
				if readErr != nil {
					http.Error(w, "binding store unavailable", 503)
					return
				}
			}
			w.WriteHeader(204)
			return
		}
	}
	http.NotFound(w, r)
}
