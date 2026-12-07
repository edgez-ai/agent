package accesscontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

func TestHijackedConsoleClosesOnPolicyChange(t *testing.T) {
	e, signer := setup(t)
	p := e.Policy()
	p.Grants[0].Permissions = append(p.Grants[0].Permissions, "console")
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		<-r.Context().Done()
	})))
	defer server.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := signed(t, signer, "GET", "/websocket/exec", nil)
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 101 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	p = e.Policy()
	p.RemoteEnabled = false
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = reader.ReadByte()
	if err == nil {
		t.Fatal("console connection survived revocation")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("console was not closed immediately")
	}
}

func TestEndpointRejectsWrongIdentityNetworkAndTransport(t *testing.T) {
	e, signer := setup(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("denied request reached upstream") }))
	defer upstream.Close()
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "app", Enabled: true, Upstream: upstream.URL, Principals: []string{"team:2"}, Methods: []string{"GET"}, AllowPaths: []string{"/"}, CIDRs: []string{"192.0.2.0/24"}, RequireHTTPS: true, RatePerMinute: 100, MaxBodyBytes: 100, TimeoutSeconds: 1}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.NotFoundHandler())
	for _, c := range []edgeaccess.Claims{
		{Actor: "user:1", HTTPS: true, ClientIP: "192.0.2.10"},
		{Actor: "user:1", Teams: []string{"team:2"}, HTTPS: false, ClientIP: "192.0.2.10"},
		{Actor: "user:1", Teams: []string{"team:2"}, HTTPS: true, ClientIP: "198.51.100.1"},
	} {
		r := httptest.NewRequest("GET", "/edgez/http/app/", nil)
		c.Audience = "edge-1"
		c.Method = "GET"
		c.URI = r.URL.RequestURI()
		token, err := edgeaccess.Sign(c, signer)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set(edgeaccess.Header, token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("got %d", w.Code)
		}
	}
}

type testSigner struct{ key *ecdsa.PrivateKey }

func (s testSigner) CreateAccessSignature(value string) (string, error) {
	hash := sha256.Sum256([]byte(value))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, hash[:])
	return base64.RawURLEncoding.EncodeToString(sig), err
}

func setup(t *testing.T) (*Engine, testSigner) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	e, err := Open(t.TempDir(), "edge-1", strings.Repeat("s", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetCurrent(nil); e.Close() })
	if err := e.Update(Policy{RemoteEnabled: true, CloudPublicKey: hex.EncodeToString(pub), Grants: []Grant{{Principal: "user:1", Permissions: []string{"inspect", "logs", "deploy"}}}}); err != nil {
		t.Fatal(err)
	}
	return e, testSigner{key}
}

func signed(t *testing.T, signer testSigner, method, path string, body io.Reader) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, path, body)
	token, err := edgeaccess.Sign(edgeaccess.Claims{Actor: "user:1", Audience: "edge-1", Method: method, URI: r.URL.RequestURI(), ClientIP: "192.0.2.10", HTTPS: true}, signer)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(edgeaccess.Header, token)
	return r
}

func TestPermissionBoundary(t *testing.T) {
	e, signer := setup(t)
	calls := 0
	h := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/v1.45/containers/json", 204}, {"GET", "/containers/a/logs?tail=10", 204},
		{"GET", "/containers/a/archive?path=/", 403}, {"GET", "/websocket/exec", 403},
		{"POST", "/containers/a/restart", 403}, {"GET", "/secrets", 403},
		{"GET", "/v1/browse/get", 403}, {"GET", "/containers/a/attach", 403},
		{"GET", "/containers/a/%61rchive", 400}, {"GET", "/containers/../secrets", 400},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signed(t, signer, tc.method, tc.path, nil))
			if w.Code != tc.status {
				t.Fatalf("got %d want %d: %s", w.Code, tc.status, w.Body.String())
			}
		})
	}
	if calls != 2 {
		t.Fatalf("denied requests reached Docker: %d calls", calls)
	}
	request := signed(t, signer, "GET", "/containers/json", nil)
	for _, want := range []int{204, 403} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request.Clone(context.Background()))
		if w.Code != want {
			t.Fatalf("replay got %d want %d", w.Code, want)
		}
	}
	request = signed(t, signer, "GET", "/containers/json", nil)
	request.URL.Path = "/images/json"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	if w.Code != 403 {
		t.Fatal("path substitution accepted")
	}
	request = httptest.NewRequest("GET", "/containers/json", nil)
	request.Header.Set("X-Edgez-User", "user:1")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request)
	if w.Code != 403 {
		t.Fatal("unsigned identity accepted")
	}
}

func TestEndpointRulesAndCredentialStripping(t *testing.T) {
	e, signer := setup(t)
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		for name := range r.Header {
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "x-portainer") || strings.HasPrefix(lower, "x-edgez") || lower == "authorization" || lower == "cookie" || lower == "x-forwarded-for" {
				t.Errorf("credential leaked: %s", name)
			}
		}
		if r.URL.Path != "/api/status" {
			t.Errorf("wrong target: %s", r.URL.Path)
		}
		w.Header().Set("Set-Cookie", "portainer=evil")
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "app", Enabled: true, Upstream: upstream.URL, Principals: []string{"user:1"}, Methods: []string{"GET", "POST"}, AllowPaths: []string{"/api"}, DenyPaths: []string{"/api/admin"}, CIDRs: []string{"192.0.2.0/24"}, RequireHTTPS: true, RatePerMinute: 2, MaxBodyBytes: 4, TimeoutSeconds: 5}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("HTTP route fell through to Docker") }))
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/edgez/http/app/api/admin", "", 403}, {"GET", "/edgez/http/app/apix/status", "", 403},
		{"DELETE", "/edgez/http/app/api/status", "", 403}, {"POST", "/edgez/http/app/api/status", "12345", 413},
		{"GET", "/edgez/http/app/api/status?token=secret-query", "", 200}, {"POST", "/edgez/http/app/api/status", "12345", 413}, {"GET", "/edgez/http/app/api/status", "", 200}, {"GET", "/edgez/http/app/api/status", "", 429},
	} {
		r := signed(t, signer, tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer cloud-secret")
		r.Header.Set("Cookie", "portainer=cloud-session")
		r.Header.Set("X-PortainerAgent-Signature", "legacy-secret")
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s got %d want %d: %s", tc.path, w.Code, tc.status, w.Body.String())
		}
		if w.Header().Get("Set-Cookie") != "" {
			t.Fatal("upstream cookie escaped")
		}
	}
	if hits != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", hits)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	for _, secret := range []string{"secret-query", "cloud-secret", "cloud-session", "legacy-secret"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("secret in audit: %s", secret)
		}
	}
}

func TestPolicyPersistsAndRevokesStreams(t *testing.T) {
	e, signer := setup(t)
	started := make(chan struct{})
	stopped := make(chan struct{})
	h := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(stopped) }))
	go h.ServeHTTP(httptest.NewRecorder(), signed(t, signer, "GET", "/containers/a/logs", nil))
	<-started
	p := e.Policy()
	old := p
	p.RemoteEnabled = false
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("active log stream was not revoked")
	}
	if err := e.Update(old); err == nil {
		t.Fatal("stale policy overwrote newer settings")
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "policy.json"))
	var saved Policy
	if json.Unmarshal(b, &saved) != nil || saved.RemoteEnabled || saved.Revision != p.Revision+1 {
		t.Fatal("saved policy mismatch")
	}
	other, err := Open(e.dir, "edge-1", strings.Repeat("s", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if other.Policy().RemoteEnabled {
		t.Fatal("remote switch did not persist")
	}
}

func TestBackgroundDeploymentRequiresExplicitHostTrustAndIsRevocable(t *testing.T) {
	e, _ := setup(t)
	SetCurrent(e)
	if _, _, err := BackgroundOperation("deploy", "stack:1"); err == nil {
		t.Fatal("background deployment bypassed policy")
	}
	p := e.Policy()
	p.BackgroundPermissions = []string{"deploy"}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BackgroundOperation("deploy", "stack:1"); err == nil {
		t.Fatal("unrestricted Compose did not require host admin trust")
	}
	p = e.Policy()
	p.BackgroundPermissions = []string{"deploy", "admin"}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	ctx, finish, err := BackgroundOperation("deploy", "stack:1")
	if err != nil {
		t.Fatal(err)
	}
	defer finish(nil)
	p = e.Policy()
	p.RemoteEnabled = false
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("background deployment lease survived revocation")
	}
}

func TestAuditFailureBlocksDocker(t *testing.T) {
	e, signer := setup(t)
	_ = e.audit.Close()
	h := e.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("Docker reached without audit") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signed(t, signer, "GET", "/containers/json", nil))
	if w.Code != 503 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestContainerCannotEscalateDeployPermission(t *testing.T) {
	e, signer := setup(t)
	calls := 0
	h := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(201) }))
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"Image":"alpine","HostConfig":{"Memory":10000000}}`, 201},
		{`{"Image":"alpine","HostConfig":{"Privileged":true}}`, 403},
		{`{"Image":"alpine","HostConfig":{"Binds":["/:/host"]}}`, 403},
		{`{"Image":"alpine","HostConfig":{"NetworkMode":"host"}}`, 403},
		{`{"Image":"alpine","HostConfig":{"Mounts":[{"Source":"edgez_agent_data","Target":"/data"}]}}`, 403},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signed(t, signer, "POST", "/v1.45/containers/create", strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Fatalf("got %d want %d", w.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatalf("unsafe container reached Docker: %d", calls)
	}
}

func TestLocalAPIAuthentication(t *testing.T) {
	e, _ := setup(t)
	for _, path := range []string{"/api/policy", "/api/audit"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "192.168.12.236:12345"
		e.AdminHandler().ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal("local API open")
		}
	}
	r := httptest.NewRequest("GET", "/api/policy", nil)
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
	w := httptest.NewRecorder()
	r.RemoteAddr = "192.168.12.236:12345"
	e.AdminHandler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS opened admin interface")
	}
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "bad", Upstream: "file:///etc/passwd"}}
	if err := p.Validate(); err == nil {
		t.Fatal("non HTTP upstream allowed")
	}
}
