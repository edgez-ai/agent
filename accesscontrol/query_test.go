package accesscontrol

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQueryRequiresExplicitEndpointApproval(t *testing.T) {
	e, signer := setup(t)
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		body, _ := io.ReadAll(r.Body)
		if r.Method != "QUERY" || string(body) != "filters=[]" {
			t.Errorf("QUERY method/body changed: %s %q", r.Method, body)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "app", Enabled: true, Upstream: upstream.URL, Principals: []string{"user:1"}, Methods: []string{"GET"}, AllowPaths: []string{"/api"}, RequireHTTPS: true, RatePerMinute: 100, MaxBodyBytes: 100, TimeoutSeconds: 5}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.NotFoundHandler())
	request := func(path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signed(t, signer, "QUERY", path, strings.NewReader("filters=[]")))
		if w.Code != want {
			t.Fatalf("%s got %d want %d: %s", path, w.Code, want, w.Body.String())
		}
	}
	request("/edgez/http/app/api/read", 403)
	p = e.Policy()
	p.Endpoints[0].Methods = append(p.Endpoints[0].Methods, "QUERY")
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	request("/edgez/http/app/api/read", 204)
	request("/edgez/http/app/other", 403)
	request("/containers/json", 403)
	if hits != 1 {
		t.Fatalf("denied QUERY reached upstream: %d hits", hits)
	}
}
