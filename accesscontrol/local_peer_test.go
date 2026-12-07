package accesscontrol

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagementListenerLANOnly(t *testing.T) {
	e, _ := setup(t)
	for _, peer := range []string{"149.28.57.171:1234", "[2001:4860:4860::8888]:1234", "", "bad", "[::ffff:149.28.57.171]:1234", "[fe80::1]:1234"} {
		for _, path := range []string{"/", "/api/policy", "/api/integrations/redeem", "/api/integration/status"} {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = peer
			r.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
			r.Header.Set("X-Forwarded-For", "192.168.12.236")
			r.Header.Set("Forwarded", "for=127.0.0.1")
			w := httptest.NewRecorder()
			e.AdminHandler().ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatalf("public or invalid peer %q path %s: %d", peer, path, w.Code)
			}
		}
	}
	for _, peer := range []string{"192.168.12.236:1234", "10.0.0.2:1234", "172.20.0.5:1234", "127.0.0.1:1234", "[::1]:1234", "[fd12::2]:1234", "[::ffff:192.168.12.236]:1234"} {
		r := httptest.NewRequest("GET", "/api/policy", nil)
		r.RemoteAddr = peer
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("s", 48))
		w := httptest.NewRecorder()
		e.AdminHandler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("valid local peer %s: %d", peer, w.Code)
		}
		r.Header.Del("Authorization")
		w = httptest.NewRecorder()
		e.AdminHandler().ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("LAN peer bypassed authentication: %d", w.Code)
		}
	}
}
