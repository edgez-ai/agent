package accesscontrol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testLANBundle(t *testing.T, domain string, names []string) (certificateBundle, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, _ := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	parsed, _ := x509.ParseCertificate(raw)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, parsed, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, _ := x509.MarshalPKCS8PrivateKey(key)
	digest := sha256.Sum256(raw)
	return certificateBundle{domain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), hex.EncodeToString(digest[:])}, roots
}
func TestLANCertificateScopeAndAtomicRetry(t *testing.T) {
	for _, kind := range []string{"valid", "wildcard", "multi-domain", "wrong-key", "untrusted", "wrong-domain"} {
		t.Run(kind, func(t *testing.T) {
			names := []string{"erp.example.test"}
			if kind == "wildcard" {
				names = []string{"*.example.test"}
			}
			if kind == "multi-domain" {
				names = append(names, "other.example.test")
			}
			b, roots := testLANBundle(t, "erp.example.test", names)
			if kind == "wrong-key" {
				b.PrivateKey = "invalid"
			}
			if kind == "wrong-domain" {
				b.Domain = "other.example.test"
			}
			if kind == "untrusted" {
				roots = x509.NewCertPool()
			}
			root := t.TempDir()
			route := lanRoute{Domain: "erp.example.test"}
			err := installLANBundle(root, route, b, roots)
			if (err == nil) != (kind == "valid") {
				t.Fatal(kind, err)
			}
			if kind == "valid" {
				old, _ := os.Readlink(filepath.Join(root, "lan-certificates", route.Domain, "current"))
				b.PrivateKey = "invalid"
				if installLANBundle(root, route, b, roots) == nil {
					t.Fatal("invalid retry accepted")
				}
				current, _ := os.Readlink(filepath.Join(root, "lan-certificates", route.Domain, "current"))
				if old != current {
					t.Fatal("failed renewal changed active key")
				}
				info, _ := os.Stat(filepath.Join(root, "lan-certificates", route.Domain, "current", "privkey.pem"))
				if info.Mode().Perm() != 0600 {
					t.Fatal("key permissions")
				}
			}
		})
	}
}
func TestCanonicalDocumentPathsRemainStructurallySafe(t *testing.T) {
	for _, raw := range []string{"/api/resource/CRM%20Lead", "/crm/%E7%BA%BF%E7%B4%A2", "/api/resource/Company/Test"} {
		u, err := url.Parse(raw)
		if err != nil || !canonicalRequestPath(u) {
			t.Fatal("valid path denied", raw)
		}
	}
	for _, raw := range []string{"/app/%2e%2e/admin", "/app%2fadmin", "/app/%252e", "/app/%5cadmin", "/app/%00", "/app/%c0%af", "/app/%c2%85", "/app/../admin"} {
		u, _ := url.Parse(raw)
		if canonicalRequestPath(u) {
			t.Fatal("unsafe path accepted", raw)
		}
	}
}
func TestLANOwnApprovalAndNoDefaultCertificate(t *testing.T) {
	e, _ := setup(t)
	domain := "erp.example.test"
	route := lanRoute{Domain: domain, BindingID: "lan-binding", Enabled: true}
	bundle, roots := testLANBundle(t, domain, []string{domain})
	if err := installLANBundle(e.dir, route, bundle, roots); err != nil {
		t.Fatal(err)
	}
	if _, err := e.lanCertificate(route); err == nil {
		t.Fatal("certificate granted unapproved route")
	}
	p := e.Policy()
	p.Endpoints = append(p.Endpoints, Endpoint{ID: route.BindingID, Enabled: true, Binding: &BindingIdentity{Domain: domain, Public: true, BasePath: "/"}, Container: &ContainerTarget{Project: "invoice", Service: "frontend", Port: 8080}, Principals: []string{"user:1"}, Methods: []string{"GET", "QUERY"}, AllowPaths: []string{"/"}, RequireHTTPS: true, RatePerMinute: 1200, MaxBodyBytes: 1024, TimeoutSeconds: 30})
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	if _, err := e.lanCertificate(route); err != nil {
		t.Fatal(err)
	}
	route.Enabled = false
	if _, err := e.lanCertificate(route); err == nil {
		t.Fatal("disabled route certificate served")
	}
	route.Enabled = true
	data, _ := json.Marshal([]lanRoute{route})
	if err := atomicPrivateFile(e.dir, "lan.json", data); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://erp.example.test/", nil)
	r.TLS = &tls.ConnectionState{ServerName: "other.example.test"}
	r.RemoteAddr = "192.168.12.236:12345"
	w := httptest.NewRecorder()
	e.serveLAN(w, r)
	if w.Code != 421 {
		t.Fatal("host/SNI mismatch accepted", w.Code)
	}
	p = e.Policy()
	p.Endpoints = p.Endpoints[:len(p.Endpoints)-1]
	if err := e.Update(p); err != nil {
		t.Fatal(err)
	}
	if _, err := e.lanCertificate(route); err == nil {
		t.Fatal("revoked binding still served")
	}
}
func TestLANPreservesApplicationAuthAndSetsTrustedSource(t *testing.T) {
	e, _ := setup(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer app-user" || r.Header.Get("X-Edgez-Client-IP") != "192.168.12.236" || r.Header.Get("X-Forwarded-For") != "192.168.12.236" {
			t.Error("client metadata/auth mismatch")
		}
		w.WriteHeader(200)
	}))
	defer backend.Close()
	r := httptest.NewRequest("GET", "https://erp.example.test/", nil)
	r.Header.Set("Authorization", "Bearer app-user")
	r.Header.Set("X-Forwarded-For", "attacker")
	r = r.WithContext(context.WithValue(r.Context(), localLANKey{}, true))
	w := httptest.NewRecorder()
	ep := Endpoint{Upstream: backend.URL, Binding: &BindingIdentity{Domain: "erp.example.test", Public: true, BasePath: "/"}, TimeoutSeconds: 30}
	e.proxyHTTP(w, r, ep, "/", edgeaccess.Claims{ClientIP: "192.168.12.236", HTTPS: true})
}
