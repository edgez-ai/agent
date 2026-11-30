package accesscontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	protocol "github.com/portainer/agent/accesscontrol/protocol"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBindingRequiresLocalApprovalAndMatchesExposure(t *testing.T) {
	e, signer := setup(t)
	b := Binding{Domain: "nginx.edge.example.com", BasePath: "/", Public: true, Project: "project", Workload: "nginx", Endpoint: Endpoint{ID: "proposal", Enabled: true, Upstream: "http://127.0.0.1:8080", Principals: []string{"user:1"}, Methods: []string{"GET", "HEAD"}, AllowPaths: []string{"/"}, RequireHTTPS: true, RatePerMinute: 120, MaxBodyBytes: 1024, TimeoutSeconds: 30, Binding: &BindingIdentity{Domain: "nginx.edge.example.com", BasePath: "/", Public: true}}}
	data, _ := json.Marshal(b)
	digest := sha256.Sum256(data)
	r := signed(t, signer, "POST", "/edgez/http/_bindings?digest="+hex.EncodeToString(digest[:]), bytes.NewReader(data))
	w := httptest.NewRecorder()
	e.Wrap(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("proposal: %d %s", w.Code, w.Body.String())
	}
	var pending Binding
	if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if pending.Status != "pending" || len(e.Policy().Endpoints) != 0 {
		t.Fatal("cloud proposal granted access")
	}
	e.mu.Lock()
	list, err := e.bindingListLocked()
	e.mu.Unlock()
	if err != nil || len(list) != 1 {
		t.Fatal("proposal not durable", err)
	}
	decision, _ := json.Marshal(map[string]any{"id": pending.ID, "approve": true, "revision": e.Policy().Revision})
	approval := httptest.NewRequest("PUT", "/api/bindings", bytes.NewReader(decision))
	approval.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
	result := httptest.NewRecorder()
	e.AdminHandler().ServeHTTP(result, approval)
	if result.Code != 204 {
		t.Fatalf("local approval: %d %s", result.Code, result.Body.String())
	}
	e.mu.Lock()
	state := e.bindingStatusLocked(pending)
	e.mu.Unlock()
	if state.Status != "approved" {
		t.Fatal(state.Status)
	}
	c := protocol.Claims{Actor: "user:1", HTTPS: true}
	status := 403
	if e.endpointAllowedLocked(pending.Endpoint, c, httptest.NewRequest("GET", "/", nil), "/", &status) {
		t.Fatal("missing signed domain accepted")
	}
	c.BasePath = b.BasePath
	c.Domain = b.Domain
	c.Public = false
	c.Visitor = "public"
	if e.endpointAllowedLocked(pending.Endpoint, c, httptest.NewRequest("GET", "/", nil), "/", &status) {
		t.Fatal("wrong exposure accepted")
	}
	c.Public = true
	if !e.endpointAllowedLocked(pending.Endpoint, c, httptest.NewRequest("GET", "/", nil), "/", &status) {
		t.Fatal("approved domain denied")
	}
	p := e.Policy()
	p.Endpoints[0].DenyPaths = []string{"/private"}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	restricted := e.bindingStatusLocked(pending)
	e.mu.Unlock()
	if restricted.Status != "approved" {
		t.Fatal("local security rule changes must retain domain approval")
	}
	if e.endpointAllowedLocked(e.Policy().Endpoints[0], c, httptest.NewRequest("GET", "/private", nil), "/private", &status) {
		t.Fatal("local path rule ignored")
	}
	revoke, _ := json.Marshal(map[string]any{"id": pending.ID, "approve": true, "revision": e.Policy().Revision})
	request := httptest.NewRequest("DELETE", "/api/bindings", bytes.NewReader(revoke))
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
	removed := httptest.NewRecorder()
	e.AdminHandler().ServeHTTP(removed, request)
	if removed.Code != 204 || len(e.Policy().Endpoints) != 0 {
		t.Fatalf("dismiss did not revoke: %d", removed.Code)
	}

}
