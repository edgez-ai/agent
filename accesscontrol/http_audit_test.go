package accesscontrol

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

func TestCloudHTTPAuditUsesVerifiedEnvelopeMetadata(t *testing.T) {
	e, signer := setup(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	const domain = "erp.example.test"
	p := e.Policy()
	p.Endpoints = []Endpoint{{ID: "audit", Enabled: true, Upstream: upstream.URL,
		Binding:    &BindingIdentity{Domain: domain, BasePath: "/", Public: true},
		Principals: []string{"user:1"}, Methods: []string{"GET"}, AllowPaths: []string{"/"},
		RequireHTTPS: true, RatePerMinute: 60, MaxBodyBytes: 1024, TimeoutSeconds: 30}}
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	h := e.Wrap(http.NotFoundHandler())
	for _, tc := range []struct {
		method string
		signed bool
		want   int
	}{{"GET", true, 204}, {"POST", true, 403}, {"GET", false, 403}} {
		r := httptest.NewRequest(tc.method, "/edgez/http/audit/private-segment?token=private-query", nil)
		if tc.signed {
			token, err := edgeaccess.Sign(edgeaccess.Claims{Actor: "user:1", Audience: "edge-1",
				Method: tc.method, URI: r.URL.RequestURI(), Domain: domain, BasePath: "/", Public: true,
				Visitor: "public", HTTPS: true, ClientIP: "192.0.2.10"}, signer)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set(edgeaccess.Header, token)
		}
		r.Header.Set("X-Forwarded-For", "203.0.113.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("HTTP %s: got %d, want %d", tc.method, w.Code, tc.want)
		}
	}
	events := completedHTTPEvents(t, e.dir)
	if len(events) != 3 {
		t.Fatalf("expected three outcomes, got %+v", events)
	}
	ok, denied, unsigned := events[0], events[1], events[2]
	if ok.RequestID == "" || ok.ClientIP != "192.0.2.10" || ok.Status != 204 ||
		ok.HTTP.Transport != cloudHTTP || ok.HTTP.Signature != "verified" ||
		ok.HTTP.Domain != domain || ok.HTTP.Method != "GET" || ok.HTTP.DurationMS == nil {
		t.Fatalf("incorrect success metadata: %+v %+v", ok, ok.HTTP)
	}
	if denied.HTTP.Signature != "verified" || denied.Status != 403 || denied.Decision != "deny" {
		t.Fatal("signed policy denial was not distinguished from unauthorized traffic")
	}
	if unsigned.HTTP.Signature != "unverified" || unsigned.HTTP.Domain != "" ||
		unsigned.ClientIP != "" || unsigned.RequestID != "" || unsigned.Status != 403 {
		t.Fatalf("unverified request leaked identity or domain: %+v", unsigned)
	}
}

func TestLANHTTPSAuditRecordsRejects(t *testing.T) {
	e, _ := setup(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://erp.example.test/not-configured", nil)
	r.RemoteAddr = "192.168.12.3:1234"
	r.TLS = &tls.ConnectionState{ServerName: "erp.example.test"}
	e.serveLAN(w, r)
	events := completedHTTPEvents(t, e.dir)
	if w.Code != 404 || len(events) != 1 || events[0].HTTP.Transport != lanHTTP ||
		events[0].HTTP.Domain != "erp.example.test" || events[0].Status != 404 ||
		events[0].ClientIP != "192.168.12.3" {
		t.Fatalf("unexpected LAN audit: status=%d events=%+v", w.Code, events)
	}
}

func completedHTTPEvents(t *testing.T, dir string) []Audit {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	var events []Audit
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "private-segment") || strings.Contains(scanner.Text(), "private-query") {
			t.Fatal("audit retained the request URI")
		}
		var event Audit
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.HTTP != nil && event.Decision != "allow" {
			events = append(events, event)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}
