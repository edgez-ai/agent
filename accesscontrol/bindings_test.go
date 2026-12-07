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
	// External return rules are device-owner settings, never cloud proposals.
	b.Endpoint.Redirects = []RedirectRule{{Method: "GET", Path: "/return", URL: "https://id.example.com/callback"}}
	rejectedData, _ := json.Marshal(b)
	rejectedDigest := sha256.Sum256(rejectedData)
	rejectedRequest := signed(t, signer, "POST", "/edgez/http/_bindings?digest="+hex.EncodeToString(rejectedDigest[:]), bytes.NewReader(rejectedData))
	rejected := httptest.NewRecorder()
	e.Wrap(http.NotFoundHandler()).ServeHTTP(rejected, rejectedRequest)
	if rejected.Code != 400 {
		t.Fatal("cloud supplied a local-only redirect rule")
	}
	b.Endpoint.Redirects = nil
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
	approval.RemoteAddr = "192.168.12.236:12345"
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
	request.RemoteAddr = "192.168.12.236:12345"
	e.AdminHandler().ServeHTTP(removed, request)
	if removed.Code != 204 || len(e.Policy().Endpoints) != 0 {
		t.Fatalf("dismiss did not revoke: %d", removed.Code)
	}

}

func TestBindingProxyUsesPublicHostAndNormalizesSameDomainRedirect(t *testing.T) {
	e, signer := setup(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Edgez-Client-IP") != "198.51.100.4" || r.Header.Get("X-Edgez-Geo-Country") != "SE" || r.Header.Get("X-Edgez-Geo-City") != "Stockholm" || r.Header.Get("X-Edgez-Geo-Source") != "ingress-geolite2" || r.Header.Get("GeoIP-City") != "" {
			t.Error("unverified application location headers")
		}
		if r.Host != "nginx.edge.example.com" || r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-Prefix") != "/app" {
			t.Error("approved public origin metadata missing")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("Cookie") != "session=application" {
			t.Error("service and application credentials mixed")
		}
		w.Header().Set("Set-Cookie", "session=updated; Path=/; HttpOnly")
		w.Header().Set("Location", "http://nginx.edge.example.com/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "app", Enabled: true, Upstream: upstream.URL, Principals: []string{"user:1"}, Methods: []string{"GET"}, AllowPaths: []string{"/"}, RequireHTTPS: true, RatePerMinute: 120, MaxBodyBytes: 1024, TimeoutSeconds: 30, Binding: &BindingIdentity{Domain: "nginx.edge.example.com", Public: true, BasePath: "/app"}}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/edgez/http/app/", nil)
	token, err := protocol.Sign(protocol.Claims{Actor: "user:1", Audience: "edge-1", Method: "GET", URI: r.URL.RequestURI(), HTTPS: true, Domain: "nginx.edge.example.com", BasePath: "/app", Public: true, Visitor: "public", ClientIP: "198.51.100.4", Geo: &protocol.Location{CountryCode: "SE", City: "Stockholm", Source: "ingress-geolite2"}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(protocol.Header, token)
	r.Header.Set("Cookie", "session=application")
	r.Header.Set("Authorization", "Bearer service-secret")
	r.Header.Set("X-API-Key", "service-secret")
	r.Header.Set("X-Edgez-Geo-City", "Forged")
	r.Header.Set("GeoIP-City", "Forged")
	w := httptest.NewRecorder()
	e.Wrap(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Location") != "/login" || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("approved app response: %d %v", w.Code, w.Header())
	}
}
