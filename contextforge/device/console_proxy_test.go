package accesscontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestReviewedCIDRs(t *testing.T) {
	proposal := []string{"192.168.0.0/16", "fd00::/8"}
	ranges, err := reviewedCIDRs([]string{"192.168.12.17/24", "192.168.12.1/24", "fd01::1/64"}, proposal)
	if err != nil || !reflect.DeepEqual(ranges, []string{"192.168.12.0/24", "fd01::/64"}) {
		t.Fatalf("unexpected normalized ranges %v, %v", ranges, err)
	}
	for _, values := range [][]string{nil, {"*"}, {"192.0.0.0/8"}, {"0.0.0.0/0"}, {"::/0"}} {
		if _, err := reviewedCIDRs(values, proposal); err == nil {
			t.Fatalf("accepted expanded ranges %v", values)
		}
	}
	if _, err := reviewedCIDRs(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleBindingNetworksAndAudit(t *testing.T) {
	e, _ := setup(t)
	b := Binding{ID: "review", Domain: "billing.example.test", BasePath: "/", Public: true,
		Project: "project", Workload: "billing",
		Endpoint: Endpoint{ID: "review", Enabled: true, Upstream: "http://127.0.0.1:8000",
			Principals: []string{"user:1"}, Methods: []string{"GET"}, AllowPaths: []string{"/"},
			CIDRs: []string{"192.168.0.0/16"}, RequireHTTPS: true, RatePerMinute: 60, MaxBodyBytes: 1024, TimeoutSeconds: 30,
			Binding: &BindingIdentity{Domain: "billing.example.test", BasePath: "/", Public: true}}}
	if err := e.saveBindingsLocked([]Binding{b}); err != nil {
		t.Fatal(err)
	}
	h := consoleDeviceAPI(e, func(context.Context, string) (string, bool) { return "operator@example.test", true })
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer synthetic")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	approve := func(revision uint64, networks string, want int) {
		t.Helper()
		w := request("PUT", "/api/bindings", fmt.Sprintf(`{"id":"review","approve":true,"revision":%d,"cidrs":%s}`, revision, networks))
		if w.Code != want {
			t.Fatalf("approve %s: got %d (%s), want %d", networks, w.Code, w.Body, want)
		}
	}
	revision := e.Policy().Revision
	approve(revision, `[]`, 400)
	approve(revision, `["192.168.12.17/24"]`, 204)
	approve(revision, `["192.168.13.0/24"]`, 409)
	approve(revision+1, `["192.168.12.17/32"]`, 204)
	audit := request("GET", "/api/audit", "")
	var entries []Audit
	if audit.Code != 200 || json.Unmarshal(audit.Body.Bytes(), &entries) != nil {
		t.Fatalf("audit response: %d %s", audit.Code, audit.Body)
	}
	for _, event := range entries {
		if event.Action == "binding.networks.update" && event.Decision == "complete" &&
			event.Actor == "operator@example.test" && event.Target == "billing.example.test/" &&
			event.PreviousCIDRs != nil && reflect.DeepEqual(*event.PreviousCIDRs, []string{"192.168.12.0/24"}) &&
			event.CIDRs != nil && reflect.DeepEqual(*event.CIDRs, []string{"192.168.12.17/32"}) {
			return
		}
	}
	t.Fatal("completed CIDR change missing from the administrator audit")
}
