package accesscontrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protocol "github.com/portainer/agent/accesscontrol/protocol"
)

func TestAuditLocationComesOnlyFromSignedClaims(t *testing.T) {
	e, signer := setup(t)
	location := &protocol.Location{CountryCode: "SE", City: "Stockholm", Source: "ingress-geolite2"}
	for _, authenticated := range []bool{true, false} {
		r := httptest.NewRequest("GET", "/containers/json", nil)
		r.Header.Set("GeoIP-Country-Code", "ZZ")
		r.Header.Set("GeoIP-City", "Forged")
		if authenticated {
			token, err := protocol.Sign(protocol.Claims{Actor: "user:1", Audience: "edge-1", Method: "GET", URI: r.URL.RequestURI(), ClientIP: "198.51.100.4", Geo: location}, signer)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set(protocol.Header, token)
		}
		w := httptest.NewRecorder()
		e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
		if authenticated && w.Code != 204 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	data, err := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var a Audit
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatal(err)
		}
		if a.Actor == "user:1" && a.Action == "inspect" {
			found = true
			if a.Geo == nil || *a.Geo != *location || a.ClientIP != "198.51.100.4" {
				t.Fatalf("signed location lost: %+v", a)
			}
		}
		if a.Actor == "unverified" && (a.Geo != nil || a.ClientIP != "") {
			t.Fatal("unverified location persisted")
		}
	}
	if !found {
		t.Fatal("missing signed audit record")
	}
}

func TestLocationValidation(t *testing.T) {
	for _, geo := range []*protocol.Location{
		{CountryCode: "SE", City: "bad\ncity", Source: "ingress-geolite2"},
		{CountryCode: "SE", City: "city", Source: "visitor"},
		{CountryCode: "USA", Source: "ingress-geolite2"},
	} {
		if geo.Valid() {
			t.Fatalf("invalid location accepted: %+v", geo)
		}
	}
	if !((*protocol.Location)(nil)).Valid() {
		t.Fatal("legacy claims without location rejected")
	}
}
