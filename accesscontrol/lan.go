package accesscontrol

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

type lanRoute struct {
	Domain      string `json:"domain"`
	BindingID   string `json:"bindingId"`
	BrokerURL   string `json:"brokerUrl"`
	BrokerToken string `json:"brokerToken,omitempty"`
	Enabled     bool   `json:"enabled"`
}
type certificateBundle struct {
	Domain      string `json:"domain"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"privateKey"`
	SHA256      string `json:"sha256"`
}

var brokerPath = regexp.MustCompile(`^/edge-lan-tls/[a-f0-9]{12}/bundle$`)

func validBroker(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Host == "platform.edgez.ai" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawPath == "" && brokerPath.MatchString(u.Path)
}
func (e *Engine) lanRoutes() ([]lanRoute, error) {
	e.lanMu.Lock()
	defer e.lanMu.Unlock()
	return e.lanRoutesLocked()
}
func (e *Engine) lanRoutesLocked() ([]lanRoute, error) {
	data, err := os.ReadFile(filepath.Join(e.dir, "lan.json"))
	if errors.Is(err, os.ErrNotExist) {
		return []lanRoute{}, nil
	}
	if err != nil {
		return nil, err
	}
	var list []lanRoute
	err = json.Unmarshal(data, &list)
	return list, err
}
func (e *Engine) localEndpoint(route lanRoute) (Endpoint, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ep := range e.policy.Endpoints {
		if ep.ID == route.BindingID && ep.Enabled && ep.Binding != nil && ep.Binding.Public && ep.Binding.Domain == route.Domain && ep.Binding.BasePath == "/" && ep.Container != nil {
			return ep, true
		}
	}
	return Endpoint{}, false
}
func (e *Engine) lanCertificate(route lanRoute) (*tls.Certificate, error) {
	if !route.Enabled {
		return nil, errors.New("LAN route disabled")
	}
	if _, ok := e.localEndpoint(route); !ok {
		return nil, errors.New("local domain approval required")
	}
	base, err := filepath.EvalSymlinks(filepath.Join(e.dir, "lan-certificates", route.Domain, "current"))
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem"))
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != route.Domain || time.Now().After(leaf.NotAfter) {
		return nil, errors.New("invalid LAN certificate")
	}
	cert.Leaf = leaf
	return &cert, nil
}
func installLANBundle(root string, route lanRoute, b certificateBundle, roots *x509.CertPool) error {
	if b.Domain != route.Domain || !bindingDomain.MatchString(route.Domain) || strings.Contains(route.Domain, "*") || !strings.Contains(route.Domain, ".") || len(b.Certificate) > 32768 || len(b.PrivateKey) > 16384 {
		return errors.New("invalid dedicated certificate bundle")
	}
	cert, err := tls.X509KeyPair([]byte(b.Certificate), []byte(b.PrivateKey))
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != route.Domain || len(leaf.IPAddresses) != 0 || time.Until(leaf.NotAfter) < 24*time.Hour {
		return errors.New("single-host current certificate required")
	}
	intermediates := x509.NewCertPool()
	for _, raw := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		intermediates.AddCert(c)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: route.Domain, Roots: roots, Intermediates: intermediates}); err != nil {
		return err
	}
	hash := sha256.Sum256(leaf.Raw)
	version := hex.EncodeToString(hash[:])
	if b.SHA256 != version {
		return errors.New("certificate digest mismatch")
	}
	base := filepath.Join(root, "lan-certificates", route.Domain)
	if err = os.MkdirAll(base, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(base, ".incoming-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = atomicPrivateFile(stage, "fullchain.pem", []byte(b.Certificate)); err != nil {
		return err
	}
	if err = atomicPrivateFile(stage, "privkey.pem", []byte(b.PrivateKey)); err != nil {
		return err
	}
	target := filepath.Join(base, version)
	if _, err = os.Stat(target); os.IsNotExist(err) {
		if err = os.Rename(stage, target); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	link := filepath.Join(base, ".current-new")
	_ = os.Remove(link)
	if err = os.Symlink(version, link); err != nil {
		return err
	}
	return os.Rename(link, filepath.Join(base, "current"))
}
func (e *Engine) refreshLAN(route lanRoute) error {
	if !validBroker(route.BrokerURL) || len(route.BrokerToken) != 64 {
		return errors.New("invalid certificate pairing")
	}
	request, err := http.NewRequest("GET", route.BrokerURL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+route.BrokerToken)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return errors.New("certificate broker unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return errors.New("certificate broker refused request")
	}
	var b certificateBundle
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(data) > 65536 || json.Unmarshal(data, &b) != nil {
		return errors.New("invalid certificate response")
	}
	e.lanMu.Lock()
	defer e.lanMu.Unlock()
	return installLANBundle(e.dir, route, b, nil)
}
func (e *Engine) lanAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		list, err := e.lanRoutes()
		if err != nil {
			http.Error(w, "LAN store unavailable", 503)
			return
		}
		out := []map[string]any{}
		for _, route := range list {
			item := map[string]any{"domain": route.Domain, "bindingId": route.BindingID, "brokerUrl": route.BrokerURL, "enabled": route.Enabled, "paired": route.BrokerToken != "", "ready": false}
			if cert, err := e.lanCertificate(route); err == nil {
				item["ready"] = true
				item["notAfter"] = cert.Leaf.NotAfter
			}
			out = append(out, item)
		}
		jsonReply(w, out)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method denied", 405)
		return
	}
	var route lanRoute
	if !decodeSmall(w, r, &route) {
		return
	}
	if !validBroker(route.BrokerURL) || !bindingDomain.MatchString(route.Domain) || strings.Contains(route.Domain, "*") {
		http.Error(w, "invalid LAN route", 400)
		return
	}
	if _, ok := e.localEndpoint(route); !ok {
		http.Error(w, "approve this public root domain/container binding locally first", 403)
		return
	}
	if e.record(Audit{Actor: "local-admin", Action: "lan.configure", Target: route.Domain, Decision: "begin"}) != nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	e.lanMu.Lock()
	list, err := e.lanRoutesLocked()
	index := -1
	if err == nil {
		for i, p := range list {
			if p.Domain == route.Domain {
				index = i
				if route.BrokerToken == "" {
					route.BrokerToken = p.BrokerToken
				}
			}
		}
	}
	if err != nil {
		e.lanMu.Unlock()
		http.Error(w, "LAN store unavailable", 503)
		return
	}
	if len(route.BrokerToken) != 64 || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(route.BrokerToken) || (index < 0 && len(list) >= 32) {
		e.lanMu.Unlock()
		http.Error(w, "invalid certificate pairing", 400)
		return
	}
	if index < 0 {
		list = append(list, route)
	} else {
		list[index] = route
	}
	data, _ := json.Marshal(list)
	err = atomicPrivateFile(e.dir, "lan.json", data)
	e.lanMu.Unlock()
	if err != nil {
		http.Error(w, "LAN store unavailable", 503)
		return
	}
	if e.record(Audit{Actor: "local-admin", Action: "lan.configure", Target: route.Domain, Decision: "allow"}) != nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	// The local owner explicitly enables this route; neither cloud proposals nor
	// an ERP pairing may install routes or grant themselves certificate access.
	go func() {
		if route.Enabled {
			err := e.refreshLAN(route)
			decision := "complete"
			if err != nil {
				decision = "failed"
			}
			_ = e.record(Audit{Actor: "local-agent", Action: "lan.certificate.sync", Target: route.Domain, Decision: decision})
		}
	}()
	jsonReply(w, map[string]bool{"saved": true})
}
func (e *Engine) startLAN() error {
	addr := os.Getenv("EDGEZ_LAN_ADDR")
	if addr == "" {
		return nil
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	e.lanStop = make(chan struct{})
	server := &http.Server{Addr: listener.Addr().String(), Handler: http.HandlerFunc(e.serveLAN), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 120 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			routes, err := e.lanRoutes()
			if err != nil {
				return nil, err
			}
			for _, route := range routes {
				if route.Domain == strings.ToLower(hello.ServerName) {
					return e.lanCertificate(route)
				}
			}
			return nil, errors.New("unknown LAN domain")
		}},
		ConnState: func(conn net.Conn, state http.ConnState) {
			e.mu.Lock()
			defer e.mu.Unlock()
			switch state {
			case http.StateNew:
				e.connections[conn] = true
			case http.StateClosed, http.StateHijacked:
				delete(e.connections, conn)
			}
		}}
	e.lanServer = server
	go func() { _ = server.ServeTLS(listener, "", "") }()
	go func() {
		for {
			routes, _ := e.lanRoutes()
			for _, route := range routes {
				if route.Enabled {
					err := e.refreshLAN(route)
					decision := "complete"
					if err != nil {
						decision = "failed"
					}
					_ = e.record(Audit{Actor: "local-agent", Action: "lan.certificate.sync", Target: route.Domain, Decision: decision})
				}
			}
			select {
			case <-e.lanStop:
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	return nil
}
func (e *Engine) serveLAN(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	a := Audit{Actor: "local-lan", Action: "lan.http", Decision: "deny", HTTP: httpAudit(lanHTTP, r.Method)}
	if r.TLS == nil || !canonicalRequestPath(r.URL) {
		e.rejectLANHTTP(w, a, started, "invalid local HTTPS request", 400)
		return
	}
	host := strings.ToLower(r.Host)
	if h, p, err := net.SplitHostPort(host); err == nil {
		if p != "443" {
			e.rejectLANHTTP(w, a, started, "unexpected HTTPS port", 421)
			return
		}
		host = h
	}
	if host != strings.ToLower(r.TLS.ServerName) {
		e.rejectLANHTTP(w, a, started, "host/SNI mismatch", 421)
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	address, parseErr := netip.ParseAddr(ip)
	address = address.Unmap()
	if err != nil || parseErr != nil || (!address.IsPrivate() && !address.IsLoopback()) {
		e.rejectLANHTTP(w, a, started, "LAN source required", 403)
		return
	}
	a.ClientIP = address.String()
	a.HTTP.Domain = host
	routes, err := e.lanRoutes()
	if err != nil {
		e.rejectLANHTTP(w, a, started, "LAN store unavailable", 503)
		return
	}
	var route *lanRoute
	for _, item := range routes {
		if item.Domain == host && item.Enabled {
			copy := item
			route = &copy
			break
		}
	}
	if route == nil {
		e.rejectLANHTTP(w, a, started, "LAN route unavailable", 404)
		return
	}
	ep, ok := e.localEndpoint(*route)
	if !ok {
		e.rejectLANHTTP(w, a, started, "domain approval revoked", 403)
		return
	}
	claims := edgeaccess.Claims{Actor: "local-lan", Visitor: "local-network", Domain: host, BasePath: "/", Public: true, HTTPS: true, ClientIP: address.String()}
	// Principals in the saved endpoint authenticate cloud controllers. A separate
	// local-owner-approved LAN route admits local visitors to PUBLIC apps only;
	// it never impersonates a cloud user or changes the saved endpoint principals.
	local := ep
	local.Principals = []string{"*"}
	status := 403
	e.mu.Lock()
	allowed := e.endpointAllowedLocked(local, claims, r, r.URL.Path, &status)
	a.Visitor = claims.Visitor
	a.Target = ep.ID
	a.Status = status
	if allowed {
		a.Decision = "allow"
		a.Status = 0
		e.sequence++
		a.RequestID = lanAuditID(started, e.sequence)
	} else {
		a.HTTP.finish(started)
	}
	auditErr := e.recordLocked(a)
	var ctx context.Context
	var cancel context.CancelFunc
	var id uint64
	if allowed && auditErr == nil {
		ctx, cancel = context.WithTimeout(r.Context(), time.Duration(ep.TimeoutSeconds)*time.Second)
		id = e.sequence
		e.active[id] = accessLease{cancel: cancel, application: true}
	}
	e.mu.Unlock()
	if auditErr != nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	if !allowed {
		http.Error(w, "denied by local application policy", status)
		return
	}
	defer func() { cancel(); e.mu.Lock(); delete(e.active, id); e.mu.Unlock() }()
	r = r.WithContext(context.WithValue(ctx, localLANKey{}, true))
	r.Body = http.MaxBytesReader(w, r.Body, ep.MaxBodyBytes)
	rw := &auditWriter{ResponseWriter: w, engine: e, ctx: ctx, application: true}
	e.proxyHTTP(rw, r, ep, r.URL.Path, claims)
	a.Decision = "complete"
	a.Status = rw.status
	if a.Status == 0 {
		a.Status = 200
	}
	a.HTTP.finish(started)
	_ = e.record(a)
}

type localLANKey struct{}

// A URL may contain canonical escaped spaces/UTF-8 document names. Structural
// escapes (slash, dot, percent, backslash, controls) remain rejected, including
// double encoding. The upstream receives the decoded, re-escaped canonical path.
func canonicalRequestPath(u *url.URL) bool {
	if !safePath(u.Path) || !utf8.ValidString(u.Path) || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return false
	}
	raw := u.EscapedPath()
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		if i+2 >= len(raw) {
			return false
		}
		b, err := hex.DecodeString(raw[i+1 : i+3])
		if err != nil || (b[0] != 0x20 && b[0] < 0x80) {
			return false
		}
		i += 2
	}
	return true
}
