package accesscontrol

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func integrationCall(e *Engine, method, path, token string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.RemoteAddr = "192.168.12.236:12345"
	e.AdminHandler().ServeHTTP(w, r)
	return w
}
func seedProjects(t *testing.T, e *Engine) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.saveBindingsLocked([]Binding{{ID: "binding_" + strings.Repeat("a", 48), Project: "invoice", Domain: "erp.example.test"}, {ID: "binding_" + strings.Repeat("b", 48), Project: "foreign", Domain: "other.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
}
func pair(t *testing.T, e *Engine, approve bool) string {
	t.Helper()
	w := integrationCall(e, "POST", "/api/integrations", strings.Repeat("s", 48), map[string]any{"name": "ERP", "project": "invoice", "canApprove": approve})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var result map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	code := result["code"].(string)
	w = integrationCall(e, "POST", "/api/integrations/redeem", "", map[string]any{"code": code})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	if result["project"] != "invoice" {
		t.Fatal("wrong project")
	}
	if replay := integrationCall(e, "POST", "/api/integrations/redeem", "", map[string]any{"code": code}); replay.Code != 401 {
		t.Fatal("pair code replay accepted")
	}
	return result["token"].(string)
}
func TestProjectPairingCannotBecomeLocalAdministrator(t *testing.T) {
	e, _ := setup(t)
	seedProjects(t, e)
	token := pair(t, e, true)
	for _, path := range []string{"/api/policy", "/api/audit", "/api/integrations", "/api/lan"} {
		if w := integrationCall(e, "GET", path, token, nil); w.Code != 401 {
			t.Fatal("delegation reached root API", path, w.Code)
		}
	}
	w := integrationCall(e, "GET", "/api/integration/bindings", token, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "foreign") || strings.Contains(w.Body.String(), "other.example") {
		t.Fatal("project isolation", w.Body.String())
	}
	if w = integrationCall(e, "POST", "/api/integration/decision", token, map[string]any{"id": "binding_" + strings.Repeat("b", 48), "approve": true, "revision": e.Policy().Revision}); w.Code != 404 {
		t.Fatal("foreign binding accepted", w.Code)
	}
	w = integrationCall(e, "GET", "/api/integrations", strings.Repeat("s", 48), nil)
	if strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "tokenHash") {
		t.Fatal("secret readback")
	}
	var list []map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w = integrationCall(e, "DELETE", "/api/integrations", strings.Repeat("s", 48), map[string]any{"id": list[0]["id"]}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = integrationCall(e, "GET", "/api/integration/status", token, nil); w.Code != 401 {
		t.Fatal("revoked token accepted")
	}
}
func TestReadOnlyPairAndExpiredCode(t *testing.T) {
	e, _ := setup(t)
	seedProjects(t, e)
	token := pair(t, e, false)
	if w := integrationCall(e, "POST", "/api/integration/decision", token, map[string]any{"id": "binding_" + strings.Repeat("a", 48), "approve": true, "revision": e.Policy().Revision}); w.Code != 403 {
		t.Fatal("read only delegation wrote", w.Code)
	}
	e.mu.Lock()
	list, _ := e.integrationsLocked()
	list[0].Expires = time.Now().Add(-time.Hour)
	_ = e.saveIntegrationsLocked(list)
	e.mu.Unlock()
	if w := integrationCall(e, "GET", "/api/integration/status", token, nil); w.Code != 401 {
		t.Fatal("expired token accepted")
	}
	for i := 0; i < 21; i++ {
		w := integrationCall(e, "POST", "/api/integrations/redeem", "", map[string]any{"code": strings.Repeat("0", 64)})
		if i == 20 && w.Code != 429 {
			t.Fatal("pairing rate limit missing", w.Code)
		}
	}
}
