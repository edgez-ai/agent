package accesscontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type integration struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Project     string    `json:"project"`
	CanApprove  bool      `json:"canApprove"`
	CodeHash    string    `json:"codeHash,omitempty"`
	CodeExpires time.Time `json:"codeExpires"`
	TokenHash   string    `json:"tokenHash,omitempty"`
	Expires     time.Time `json:"expires"`
}
type adminActorKey struct{}

func adminActor(r *http.Request) string {
	if actor, ok := r.Context().Value(adminActorKey{}).(string); ok {
		return actor
	}
	return "local-admin"
}
func randomSecret() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func secretHash(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func matchesSecret(v, hash string) bool {
	actual := secretHash(v)
	return len(hash) == 64 && subtle.ConstantTimeCompare([]byte(actual), []byte(hash)) == 1
}
func (e *Engine) integrationsLocked() ([]integration, error) {
	var list []integration
	b, err := os.ReadFile(filepath.Join(e.dir, "integrations.json"))
	if errors.Is(err, os.ErrNotExist) {
		return []integration{}, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(b, &list)
	return list, err
}
func (e *Engine) saveIntegrationsLocked(list []integration) error {
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return atomicPrivateFile(e.dir, "integrations.json", b)
}
func atomicPrivateFile(dir, name string, b []byte) error {
	f, err := os.CreateTemp(dir, ".private-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	c := f.Close()
	if err == nil {
		err = c
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
func decodeSmall(w http.ResponseWriter, r *http.Request, value any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func jsonReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Only the existing local administrator can issue/revoke project-bound pairings.
// A code is single-use, expires in five minutes and never contains the admin token.
func (e *Engine) integrationOwner(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	list, err := e.integrationsLocked()
	if err != nil {
		http.Error(w, "pairing store unavailable", 503)
		return
	}
	switch r.Method {
	case "GET":
		out := []map[string]any{}
		for _, p := range list {
			out = append(out, map[string]any{"id": p.ID, "name": p.Name, "project": p.Project, "canApprove": p.CanApprove, "expires": p.Expires, "paired": p.TokenHash != ""})
		}
		jsonReply(w, out)
	case "POST":
		var req struct {
			Name       string `json:"name"`
			Project    string `json:"project"`
			CanApprove bool   `json:"canApprove"`
		}
		if !decodeSmall(w, r, &req) {
			return
		}
		if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`).MatchString(req.Project) || strings.TrimSpace(req.Name) == "" || len(req.Name) > 80 || len(list) >= 32 {
			http.Error(w, "invalid pairing", 400)
			return
		}
		bindings, err := e.bindingListLocked()
		if err != nil {
			http.Error(w, "binding store unavailable", 503)
			return
		}
		found := false
		for _, b := range bindings {
			if b.Project == req.Project {
				found = true
			}
		}
		if !found {
			http.Error(w, "unknown local project", 400)
			return
		}
		code := randomSecret()
		item := integration{ID: randomSecret()[:16], Name: req.Name, Project: req.Project, CanApprove: req.CanApprove, CodeHash: secretHash(code), CodeExpires: time.Now().Add(5 * time.Minute), Expires: time.Now().Add(90 * 24 * time.Hour)}
		if e.recordLocked(Audit{Actor: "local-admin", Action: "integration.issue", Target: item.Project, Decision: "allow"}) != nil || e.saveIntegrationsLocked(append(list, item)) != nil {
			http.Error(w, "pairing unavailable", 503)
			return
		}
		jsonReply(w, map[string]any{"id": item.ID, "code": code, "expires": item.CodeExpires})
	case "DELETE":
		var req struct {
			ID string `json:"id"`
		}
		if !decodeSmall(w, r, &req) {
			return
		}
		out := []integration{}
		for _, p := range list {
			if p.ID != req.ID {
				out = append(out, p)
			}
		}
		if len(out) == len(list) {
			http.NotFound(w, r)
			return
		}
		if e.recordLocked(Audit{Actor: "local-admin", Action: "integration.revoke", Target: req.ID, Decision: "allow"}) != nil || e.saveIntegrationsLocked(out) != nil {
			http.Error(w, "revocation unavailable", 503)
			return
		}
		jsonReply(w, map[string]bool{"revoked": true})
	default:
		http.Error(w, "method denied", 405)
	}
}
func (e *Engine) integrationRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method denied", 405)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeSmall(w, r, &req) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.pairWindow.start) >= time.Minute {
		e.pairWindow = window{start: time.Now()}
	}
	e.pairWindow.count++
	if e.pairWindow.count > 20 {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "try later", 429)
		return
	}
	list, err := e.integrationsLocked()
	if err != nil {
		http.Error(w, "pairing unavailable", 503)
		return
	}
	for i, p := range list {
		if !time.Now().Before(p.CodeExpires) || !matchesSecret(req.Code, p.CodeHash) {
			continue
		}
		token := randomSecret()
		list[i].CodeHash = ""
		list[i].TokenHash = secretHash(token)
		bindings, err := e.bindingListLocked()
		if err != nil {
			http.Error(w, "binding store unavailable", 503)
			return
		}
		domains := []string{}
		for _, b := range bindings {
			if b.Project == p.Project {
				domains = append(domains, b.Domain)
			}
		}
		if e.recordLocked(Audit{Actor: "integration:" + p.ID, Action: "integration.pair", Target: p.Project, Decision: "allow"}) != nil || e.saveIntegrationsLocked(list) != nil {
			http.Error(w, "pairing unavailable", 503)
			return
		}
		jsonReply(w, map[string]any{"token": token, "project": p.Project, "domains": domains, "expires": p.Expires})
		return
	}
	http.Error(w, "invalid or expired pairing", 401)
}
func (e *Engine) integrated(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	e.mu.Lock()
	list, err := e.integrationsLocked()
	var paired *integration
	if err == nil && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		for _, p := range list {
			if time.Now().Before(p.Expires) && matchesSecret(token, p.TokenHash) {
				copy := p
				paired = &copy
				break
			}
		}
	}
	e.mu.Unlock()
	if paired == nil {
		http.Error(w, "invalid integration credential", 401)
		return
	}
	p := *paired
	r = r.WithContext(context.WithValue(r.Context(), adminActorKey{}, "integration:"+p.ID))
	if r.Method == "GET" && r.URL.Path == "/api/integration/status" {
		policy := e.Policy()
		jsonReply(w, map[string]any{"revision": policy.Revision, "remoteEnabled": policy.RemoteEnabled, "project": p.Project, "canApprove": p.CanApprove && !policy.RemoteReadOnly})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/integration/bindings" {
		e.mu.Lock()
		bindings, err := e.bindingListLocked()
		out := []Binding{}
		if err == nil {
			for _, b := range bindings {
				if b.Project == p.Project {
					out = append(out, e.bindingStatusLocked(b))
				}
			}
		}
		e.mu.Unlock()
		if err != nil {
			http.Error(w, "binding store unavailable", 503)
			return
		}
		jsonReply(w, out)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/api/integration/decision" {
		if e.Policy().RemoteReadOnly {
			http.Error(w, "remote Agent settings are read-only", 403)
			return
		}
		if !p.CanApprove {
			http.Error(w, "approval not delegated", 403)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			http.Error(w, "request too large", 413)
			return
		}
		var decision struct {
			ID       string `json:"id"`
			Approve  bool   `json:"approve"`
			Revision uint64 `json:"revision"`
		}
		copy := r.Clone(r.Context())
		copy.Body = io.NopCloser(bytes.NewReader(data))
		if !decodeSmall(w, copy, &decision) {
			return
		}
		e.mu.Lock()
		bindings, err := e.bindingListLocked()
		allowed := false
		for _, b := range bindings {
			if b.ID == decision.ID && b.Project == p.Project {
				allowed = true
			}
		}
		e.mu.Unlock()
		if err != nil {
			http.Error(w, "binding store unavailable", 503)
			return
		}
		if !allowed {
			http.NotFound(w, r)
			return
		}
		r.Method = "PUT"
		r.Body = io.NopCloser(bytes.NewReader(data))
		rec := &integrationResponse{ResponseWriter: w}
		e.bindingAdmin(rec, r)
		if !rec.wrote {
			jsonReply(w, map[string]bool{"saved": true})
		}
		return
	}
	http.NotFound(w, r)
}

type integrationResponse struct {
	http.ResponseWriter
	wrote bool
}

func (w *integrationResponse) WriteHeader(code int) {
	if code == 204 {
		return
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}
func (w *integrationResponse) Write(data []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(data)
}
