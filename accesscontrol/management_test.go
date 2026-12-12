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

func enrollTestDevice(t *testing.T, e *Engine) deviceAuthenticator {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/device-authenticator", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
	w := httptest.NewRecorder()
	e.AdminHandler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("enrollment failed: %d %s", w.Code, w.Body)
	}
	state, err := e.deviceAuthenticatorLocked()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func otpForTest(t *testing.T, state deviceAuthenticator) string {
	t.Helper()
	seed, err := deviceSecretEncoding.DecodeString(state.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return deviceOTP(seed, time.Now().Unix()/30)
}

func TestCloudOnlyDomainDecisionRequiresDeviceOTP(t *testing.T) {
	e, signer := setup(t)
	e.cloudOnly = true
	policy := e.Policy()
	policy.ManagementPrincipal = "user:1"
	if err := e.Update(policy); err != nil {
		t.Fatal(err)
	}
	const domain = "example.edge.example.com"
	binding := Binding{
		ID: "binding_123", Domain: domain, BasePath: "/", Public: true, Project: "project", Workload: "web",
		Endpoint: Endpoint{
			ID: "binding_123", Enabled: true, Container: &ContainerTarget{Project: "project", Service: "web", Port: 8080},
			Binding: &BindingIdentity{Domain: domain, BasePath: "/", Public: true}, Principals: []string{"user:1"},
			Methods: []string{"GET"}, AllowPaths: []string{"/"}, RequireHTTPS: true,
			RatePerMinute: 60, MaxBodyBytes: 1024, TimeoutSeconds: 30,
		},
	}
	if err := e.saveBindingsLocked([]Binding{binding}); err != nil {
		t.Fatal(err)
	}
	authenticator := enrollTestDevice(t, e)
	h := e.Wrap(http.NotFoundHandler())
	send := func(approve bool, otp string) int {
		t.Helper()
		body, err := json.Marshal(map[string]any{
			"revision": e.Policy().Revision, "administrator": "owner", "deviceOTP": otp,
			"bindingDecision": map[string]any{"id": binding.ID, "approve": approve},
		})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signed(t, signer, "PUT", "/edgez/http/_management", bytes.NewReader(body)))
		return w.Code
	}
	if got := send(true, ""); got != http.StatusBadRequest || len(e.Policy().Endpoints) != 0 {
		t.Fatalf("approval without OTP changed policy: %d", got)
	}
	code := otpForTest(t, authenticator)
	if got := send(true, code); got != http.StatusOK || len(e.Policy().Endpoints) != 1 {
		t.Fatalf("signed approval with device OTP failed: %d", got)
	}
	if got := send(false, code); got < 400 || len(e.Policy().Endpoints) != 1 {
		t.Fatalf("replayed OTP changed policy: %d", got)
	}
}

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
	authenticator := enrollTestDevice(t, e)
	pair := local("POST", "/api/local-sign-in", nil, "", 200)
	var proof map[string]string
	if err := json.Unmarshal(pair.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	body := pair.Body.Bytes()
	local("POST", "/api/local-sign-in/finish", body, "", 202)
	h := e.Wrap(http.NotFoundHandler())
	approval, err := json.Marshal(map[string]string{"localLoginCode": proof["code"], "administrator": "owner", "deviceOTP": otpForTest(t, authenticator)})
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
	authenticator := enrollTestDevice(t, e)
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
		strings.NewReader(fmt.Sprintf(`{"administrator":"owner","deviceOTP":%q,"revision":%d,"grants":[{"principal":"user:1","permissions":["inspect"]}]}`, otpForTest(t, authenticator), e.Policy().Revision)))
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

func TestDeviceAuthenticatorHasIndependentSeedsAndRejectsReplay(t *testing.T) {
	first, _ := setup(t)
	second, _ := setup(t)
	one, two := enrollTestDevice(t, first), enrollTestDevice(t, second)
	if one.Secret == two.Secret {
		t.Fatal("two Agents share an Authenticator seed")
	}
	code := otpForTest(t, one)
	w := httptest.NewRecorder()
	if !first.consumeDeviceOTPLocked(w, code, "test") {
		t.Fatalf("device rejected its own code: %s", w.Body)
	}
	w = httptest.NewRecorder()
	if first.consumeDeviceOTPLocked(w, code, "test") || w.Code != http.StatusForbidden {
		t.Fatal("device accepted a previously used code")
	}
}

func TestConsoleAuthenticatorRequiresFirstCodeBeforeEnrollment(t *testing.T) {
	e, signer := setup(t)
	p := e.Policy()
	p.ManagementPrincipal = "user:1"
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.NotFoundHandler())
	put := func(body map[string]string, status int) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signed(t, signer, "PUT", "/edgez/http/_management", bytes.NewReader(payload)))
		if w.Code != status {
			t.Fatalf("got %d, want %d", w.Code, status)
		}
		return w
	}
	start := map[string]string{"administrator": "owner", "authenticatorSetup": "start", "deviceLabel": "jetson1"}
	w := put(start, 200)
	var enrollment map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &enrollment); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enrollment["uri"], "otpauth://totp/") || enrollment["enrollmentId"] == "" {
		t.Fatal("invalid Authenticator provisioning response")
	}
	if configured, err := e.deviceAuthenticatorStatus(); err != nil || configured {
		t.Fatal("pending seed activated before first code verification")
	}
	code := otpForTest(t, deviceAuthenticator{Secret: e.deviceEnrollment.secret})
	confirm := map[string]string{"administrator": "outsider", "authenticatorSetup": "confirm", "enrollmentId": enrollment["enrollmentId"], "deviceOTP": code}
	put(confirm, 400)
	confirm["administrator"] = "owner"
	confirm["deviceOTP"] = "invalid"
	put(confirm, 400)
	confirm["deviceOTP"] = code
	put(confirm, 200)
	if configured, err := e.deviceAuthenticatorStatus(); err != nil || !configured {
		t.Fatal("verified seed did not become active")
	}
	put(start, 409)
}
