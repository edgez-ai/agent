package accesscontrol

import (
	protocol "github.com/portainer/agent/accesscontrol/protocol"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExternalRedirectRequiresExactLocalCallbackApproval(t *testing.T) {
	const callback = "https://chatgpt.com/connector_platform_oauth_redirect"
	for _, c := range []struct {
		name, method, path, location string
		approved                     bool
		want                         int
	}{
		{"default deny", "POST", "/oauth/finance/approve", callback + "?code=synthetic&state=test", false, 502},
		{"approved OAuth callback", "POST", "/oauth/finance/approve", callback + "?code=synthetic&state=test&iss=https%3A%2F%2Ferp.example.com", true, 302},
		{"other source path", "POST", "/other", callback, true, 502},
		{"other method", "GET", "/oauth/finance/approve", callback, true, 502},
		{"other host", "POST", "/oauth/finance/approve", "https://evil.example/connector_platform_oauth_redirect", true, 502},
		{"host suffix", "POST", "/oauth/finance/approve", "https://chatgpt.com.evil.example/connector_platform_oauth_redirect", true, 502},
		{"other callback", "POST", "/oauth/finance/approve", "https://chatgpt.com/other", true, 502},
		{"encoded callback", "POST", "/oauth/finance/approve", "https://chatgpt.com/%63onnector_platform_oauth_redirect", true, 502},
		{"HTTP downgrade", "POST", "/oauth/finance/approve", "http://chatgpt.com/connector_platform_oauth_redirect", true, 502},
		{"userinfo", "POST", "/oauth/finance/approve", "https://user@chatgpt.com/connector_platform_oauth_redirect", true, 502},
		{"fragment", "POST", "/oauth/finance/approve", callback + "#fragment", true, 502},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, signer := setup(t)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", c.location)
				w.WriteHeader(302)
			}))
			defer upstream.Close()
			p := e.Policy()
			ep := Endpoint{ID: "app", Enabled: true, Upstream: upstream.URL, Principals: []string{"user:1"}, Methods: []string{"GET", "POST"}, AllowPaths: []string{"/"}, RequireHTTPS: true, RatePerMinute: 120, MaxBodyBytes: 1024, TimeoutSeconds: 30, Binding: &BindingIdentity{Domain: "erp.example.com", Public: true, BasePath: "/"}}
			if c.approved {
				ep.Redirects = []RedirectRule{{Method: "POST", Path: "/oauth/finance/approve", URL: callback}}
			}
			p.Endpoints = []Endpoint{ep}
			if err := e.Update(p); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(c.method, "/edgez/http/app"+c.path, nil)
			token, err := protocol.Sign(protocol.Claims{Actor: "user:1", Audience: "edge-1", Method: c.method, URI: r.URL.RequestURI(), HTTPS: true, Domain: "erp.example.com", BasePath: "/", Public: true, Visitor: "public", ClientIP: "198.51.100.4"}, signer)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set(protocol.Header, token)
			w := httptest.NewRecorder()
			e.Wrap(http.NotFoundHandler()).ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("status %d want %d", w.Code, c.want)
			}
			if w.Code == 302 && w.Header().Get("Location") != c.location {
				t.Fatal("approved OAuth callback changed")
			}
		})
	}
}
