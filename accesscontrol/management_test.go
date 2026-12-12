package accesscontrol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCloudSettingsReadOnlyKeepsDockerAndBackgroundGrants(t *testing.T) {
	e, signer := setup(t)
	p := e.Policy()
	p.Grants[0].Permissions = append(p.Grants[0].Permissions, "admin", "operate")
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
