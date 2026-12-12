package accesscontrol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudSettingsReadOnlyKeepsDockerAndBackgroundGrants(t *testing.T) {
	e, signer := setup(t)
	p := e.Policy()
	p.ManagementPrincipal = "user:1"
	p.Grants[0].Permissions = append(p.Grants[0].Permissions, "operate")
	p.BackgroundPermissions = []string{"deploy", "admin"}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	SetCurrent(e)
	lease, finish, err := BackgroundOperation("deploy", "stack:1")
	if err != nil {
		t.Fatal(err)
	}
	defer finish(nil)
	handler := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	const path = "/edgez/http/_management"
	request := func(method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, signed(t, signer, method, path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s %s got %d, want %d (%s)", method, path, w.Code, status, w.Body)
		}
		return w
	}
	revision := e.Policy().Revision
	request("PUT", path, fmt.Sprintf(`{"revision":%d,"grants":[]}`, revision), 403)
	p = e.Policy()
	p.AllowCloudPolicyEdits = true
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	revision = e.Policy().Revision
	request("PUT", path, fmt.Sprintf(`{"revision":%d,"remoteReadOnly":false}`, revision), 403)
	request("PUT", path, fmt.Sprintf(`{"revision":%d,"remoteReadOnly":true}`, revision), 200)
	if lease.Err() != nil {
		t.Fatal("locking settings revoked an already approved deployment")
	}
	if err := BackgroundAllowed("deploy", "stack:2"); err != nil {
		t.Fatal(err)
	}
	request("POST", "/containers/application/start", "", 204)
	request("POST", "/edgez/http/_bindings", "{}", 400)
	request("PUT", path, fmt.Sprintf(`{"revision":%d,"grants":[]}`, revision+1), 403)
	request("PUT", path, fmt.Sprintf(`{"revision":%d,"pauseBackground":true}`, revision+1), 403)
	w := request("GET", path, "", 200)
	var settings managementSettings
	if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil || !settings.RemoteReadOnly || settings.CanEdit {
		t.Fatalf("unexpected settings response %s", w.Body)
	}
	p = e.Policy()
	p.RemoteReadOnly = false
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewRequest("PUT", "/api/policy", strings.NewReader(string(body)))
	local.RemoteAddr = "127.0.0.1:8080"
	local.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
	w = httptest.NewRecorder()
	e.AdminHandler().ServeHTTP(w, local)
	if w.Code != 200 || e.Policy().RemoteReadOnly {
		t.Fatalf("local unlock failed %d (%s)", w.Code, w.Body)
	}
}

func TestCloudGrantSaveKeepsApplicationProxyConnected(t *testing.T) {
	e, signer := setup(t)
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
			_, _ = w.Write([]byte("still connected"))
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer close(release)
	p := e.Policy()
	p.AllowCloudPolicyEdits = true
	p.Grants[0].Permissions = append(p.Grants[0].Permissions, "admin")
	p.Endpoints = []Endpoint{{
		ID: "app", Enabled: true, Upstream: upstream.URL,
		Principals: []string{"user:1"}, Methods: []string{"GET"},
		AllowPaths: []string{"/"}, RequireHTTPS: true, RatePerMinute: 60,
		MaxBodyBytes: 1024, TimeoutSeconds: 30,
	}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.NotFoundHandler())
	response := make(chan *httptest.ResponseRecorder, 1)
	app := signed(t, signer, "GET", "/edgez/http/app/", nil)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, app)
		response <- w
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("application proxy did not connect")
	}
	save := signed(t, signer, "PUT", "/edgez/http/_management",
		strings.NewReader(fmt.Sprintf(`{"revision":%d,"grants":[{"principal":"user:1","permissions":["inspect","admin"]}]}`, e.Policy().Revision)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, save)
	if w.Code != 200 {
		t.Fatalf("grant update failed: %d %s", w.Code, w.Body)
	}
	select {
	case result := <-response:
		t.Fatalf("grant save disconnected the proxy: %d %s", result.Code, result.Body)
	default:
	}
	release <- struct{}{}
	select {
	case result := <-response:
		if result.Code != 200 || result.Body.String() != "still connected" {
			t.Fatalf("application proxy returned %d %s", result.Code, result.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("application proxy did not complete")
	}
}
