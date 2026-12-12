package accesscontrol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalLoginRequiresSignedConsoleApproval(t *testing.T) {
	e, signer := setup(t)
	p := e.Policy()
	p.ManagementPrincipal = "user:1"
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	local := func(method, path string, body []byte, token string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.RemoteAddr = "127.0.0.1:8080"
		r.Header.Set("Authorization", "Bearer "+token)
		e.AdminHandler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s got %d, want %d", method, path, w.Code, status)
		}
		return w
	}
	pair := local("POST", "/api/local-sign-in", nil, "", 200)
	var proof map[string]string
	if err := json.Unmarshal(pair.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	body := pair.Body.Bytes()
	local("POST", "/api/local-sign-in/finish", body, "", 202)
	h := e.Wrap(http.NotFoundHandler())
	approval, err := json.Marshal(map[string]string{"localLoginCode": proof["code"], "administrator": "owner"})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signed(t, signer, "PUT", "/edgez/http/_management", bytes.NewReader(approval)))
	if w.Code != 200 {
		t.Fatalf("signed approval failed: %d", w.Code)
	}
	local("POST", "/api/local-sign-in/finish", []byte(`{"code":"`+proof["code"]+`","secret":"invalid"}`), "", 410)
	session := local("POST", "/api/local-sign-in/finish", body, "", 200)
	var granted map[string]string
	if err := json.Unmarshal(session.Body.Bytes(), &granted); err != nil {
		t.Fatal(err)
	}
	local("GET", "/api/policy", nil, granted["token"], 200)
	local("POST", "/api/local-sign-in/finish", body, "", 410)
	local("DELETE", "/api/session", nil, granted["token"], 204)
	local("GET", "/api/policy", nil, granted["token"], 401)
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
	p.ManagementPrincipal = "user:1"
	p.AllowCloudPolicyEdits = true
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
		strings.NewReader(fmt.Sprintf(`{"administrator":"owner","revision":%d,"grants":[{"principal":"user:1","permissions":["inspect"]}]}`, e.Policy().Revision)))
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
