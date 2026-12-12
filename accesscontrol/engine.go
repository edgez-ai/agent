package accesscontrol

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

type Audit struct {
	HTTP      *HTTPAudit           `json:"http,omitempty"`
	ClientIP  string               `json:"clientIp,omitempty"`
	Geo       *edgeaccess.Location `json:"geo,omitempty"`
	Time      time.Time            `json:"time"`
	RequestID string               `json:"requestId"`
	Actor     string               `json:"actor"`
	Action    string               `json:"action"`
	Target    string               `json:"target"`
	Decision  string               `json:"decision"`
	Status    int                  `json:"status,omitempty"`
	Visitor   string               `json:"visitor,omitempty"`
}

type Engine struct {
	cloudOnly        bool
	containerMu      sync.Mutex
	lanMu            sync.Mutex
	lanServer        *http.Server
	lanStop          chan struct{}
	lanClose         sync.Once
	mu               sync.Mutex
	dir, audience    string
	adminHash        [32]byte
	policy           Policy
	nonces           map[string]int64
	active           map[uint64]accessLease
	connections      map[net.Conn]bool
	sequence         uint64
	audit            *os.File
	auditSize        int64
	auditError       error
	limits           map[string]window
	localLogins      map[string]localLogin
	localSessions    map[string]localSession
	deviceEnrollment deviceEnrollment
	deviceOTPWindow  window
	adminWindow      window
	pairWindow       window
}

type accessLease struct {
	cancel   context.CancelFunc
	endpoint string
}

type window struct {
	start time.Time
	count int
}

var current atomic.Pointer[Engine]

func SetCurrent(e *Engine) { current.Store(e) }

// BackgroundAllowed protects work received outside the interactive API. It does
// not assert that a queued command's historical creator is its current actor.
func BackgroundAllowed(permission, target string) error {
	e := current.Load()
	if e == nil {
		return nil
	} // extension is opt-in; configured engines fail closed
	e.mu.Lock()
	defer e.mu.Unlock()
	decision := "deny"
	if e.policy.allowsBackground(permission) {
		decision = "allow"
	}
	if err := e.recordLocked(Audit{Actor: "cloud-system", Action: permission, Target: target, Decision: decision}); err != nil {
		return err
	}
	if decision == "deny" {
		return errors.New("denied by local edge access policy")
	}
	return nil
}

func Open(dir, audience, adminToken string) (*Engine, error) {
	if len(adminToken) < 32 || audience == "" {
		return nil, errors.New("admin token must be at least 32 characters and EDGE_ID must be set")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	e := &Engine{dir: dir, audience: audience, adminHash: sha256.Sum256([]byte(adminToken)), nonces: map[string]int64{}, active: map[uint64]accessLease{}, connections: map[net.Conn]bool{}, limits: map[string]window{}, localLogins: map[string]localLogin{}, localSessions: map[string]localSession{}}
	b, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err == nil {
		if err = json.Unmarshal(b, &e.policy); err != nil {
			return nil, err
		}
		if err = e.policy.Validate(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	e.audit, e.auditSize = f, info.Size()
	return e, nil
}

func (e *Engine) Close() error {
	e.lanClose.Do(func() {
		if e.lanStop != nil {
			close(e.lanStop)
		}
		if e.lanServer != nil {
			_ = e.lanServer.Close()
		}
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, lease := range e.active {
		lease.cancel()
	}
	for conn := range e.connections {
		conn.Close()
	}
	return e.audit.Close()
}

func (e *Engine) Policy() Policy {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, _ := json.Marshal(e.policy)
	var p Policy
	_ = json.Unmarshal(b, &p)
	return p
}

func (e *Engine) Update(p Policy) error { return e.updateAs(p, "local-admin") }
func (e *Engine) updateAs(p Policy, actor string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.Revision != e.policy.Revision {
		return errors.New("policy changed; reload before saving")
	}
	if err := e.recordLocked(Audit{Actor: actor, Action: "policy.update", Target: "local-policy", Decision: "begin"}); err != nil {
		return err
	}
	p.Revision++
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(e.dir, ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(e.dir, "policy.json"))
	}
	if err != nil {
		return err
	}
	previous := e.policy
	previous.Revision = p.Revision
	previous.PauseBackground = p.PauseBackground
	previous.AllowCloudPolicyEdits = p.AllowCloudPolicyEdits
	previous.ManagementPrincipal = p.ManagementPrincipal
	e.policy = p
	if !reflect.DeepEqual(previous, p) {
		dockerChanged := !reflect.DeepEqual(previous.Grants, p.Grants) ||
			!reflect.DeepEqual(previous.BackgroundPermissions, p.BackgroundPermissions)
		trustChanged := previous.RemoteEnabled != p.RemoteEnabled || previous.CloudPublicKey != p.CloudPublicKey
		endpoints := make(map[string]Endpoint, len(p.Endpoints))
		for _, endpoint := range p.Endpoints {
			endpoints[endpoint.ID] = endpoint
		}
		changed := make(map[string]bool)
		for _, endpoint := range previous.Endpoints {
			if !reflect.DeepEqual(endpoint, endpoints[endpoint.ID]) {
				changed[endpoint.ID] = true
				delete(e.limits, endpoint.ID)
			}
		}
		for _, lease := range e.active {
			if trustChanged || changed[lease.endpoint] || lease.endpoint == "" && dockerChanged {
				lease.cancel()
			}
		}
		for conn, application := range e.connections {
			if trustChanged || !application && dockerChanged {
				conn.Close()
			}
		}
		if trustChanged {
			e.limits = map[string]window{}
		}
	}
	return e.recordLocked(Audit{Actor: actor, Action: "policy.update", Target: "local-policy", Decision: "complete"})
}

func (e *Engine) recordLocked(a Audit) error {
	if e.auditError != nil {
		return e.auditError
	}
	a.Time = time.Now().UTC()
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if e.auditSize+int64(len(b)+1) > 10<<20 {
		if err = e.audit.Close(); err == nil {
			for i := 4; i >= 1; i-- {
				old := filepath.Join(e.dir, fmt.Sprintf("audit.jsonl.%d", i))
				if renameErr := os.Rename(old, filepath.Join(e.dir, fmt.Sprintf("audit.jsonl.%d", i+1))); renameErr != nil && !errors.Is(renameErr, os.ErrNotExist) {
					err = renameErr
					break
				}
			}
		}
		if err == nil {
			err = os.Rename(filepath.Join(e.dir, "audit.jsonl"), filepath.Join(e.dir, "audit.jsonl.1"))
		}
		if err == nil {
			e.audit, err = os.OpenFile(filepath.Join(e.dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		}
		e.auditSize = 0
	}
	if err == nil {
		var n int
		n, err = e.audit.Write(append(b, '\n'))
		e.auditSize += int64(n)
	}
	if err == nil {
		err = e.audit.Sync()
	}
	e.auditError = err
	return err
}

func (e *Engine) record(a Audit) error { e.mu.Lock(); defer e.mu.Unlock(); return e.recordLocked(a) }

func (e *Engine) authenticateLocked(r *http.Request) (edgeaccess.Claims, error) {
	key, err := edgeaccess.PublicKey(e.policy.CloudPublicKey)
	if err != nil {
		return edgeaccess.Claims{}, err
	}
	now := time.Now()
	c, err := edgeaccess.Verify(r.Header.Get(edgeaccess.Header), key, e.audience, r, now)
	if err != nil {
		return c, err
	}
	for nonce, expiry := range e.nonces {
		if expiry <= now.Unix() {
			delete(e.nonces, nonce)
		}
	}
	if _, exists := e.nonces[c.Nonce]; exists || len(e.nonces) >= 100000 {
		return edgeaccess.Claims{}, errors.New("access envelope replay or capacity exceeded")
	}
	e.nonces[c.Nonce] = c.Expires
	return c, nil
}

func (e *Engine) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == "/edgez/http/_management" {
			e.cloudManagement(w, r)
			return
		}
		if r.URL.Path == "/edgez/http/_bindings" {
			e.bindingCloud(w, r)
			return
		}
		if r.URL.Path == "/ping" && r.Method == "GET" {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		isHTTP := strings.HasPrefix(r.URL.Path, "/edgez/http/")
		if !canonicalRequestPath(r.URL) {
			rejected := Audit{Actor: "unverified", Action: "request", Target: "noncanonical-path", Decision: "deny", Status: http.StatusBadRequest}
			if isHTTP {
				rejected.HTTP = httpAudit(cloudHTTP, r.Method)
				rejected.HTTP.Signature = "unverified"
				rejected.HTTP.finish(started)
			}
			if err := e.record(rejected); err != nil {
				http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "noncanonical path", http.StatusBadRequest)
			return
		}
		e.mu.Lock()
		c, authErr := e.authenticateLocked(r)
		permission := DockerPermission(r.Method, r.URL.Path)
		var endpoint *Endpoint
		proxyPath := ""
		if isHTTP {
			permission = "http"
			parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/edgez/http/"), "/", 2)
			proxyPath = "/"
			if len(parts) == 2 {
				proxyPath += parts[1]
			}
			for _, ep := range e.policy.Endpoints {
				if ep.ID == parts[0] {
					copy := ep
					endpoint = &copy
					break
				}
			}
		}
		allowed := authErr == nil && e.policy.allows(c, permission)
		isAdmin := authErr == nil && e.policy.allows(c, "admin")
		status := http.StatusForbidden
		if permission == "http" {
			allowed = authErr == nil && e.policy.RemoteEnabled && endpoint != nil && e.endpointAllowedLocked(*endpoint, c, r, proxyPath, &status)
		}
		decision := "deny"
		if allowed {
			decision = "allow"
		}
		target := permission
		if permission == "http" && endpoint != nil {
			target = endpoint.ID
		} else if permission != "http" {
			target = r.URL.Path
		}
		if authErr != nil {
			c.Actor = "unverified"
			c.ClientIP = ""
			c.Geo = nil
		}
		a := Audit{ClientIP: c.ClientIP, Geo: c.Geo, RequestID: c.Nonce, Actor: c.Actor, Visitor: c.Visitor, Action: permission, Target: target, Decision: decision}
		if isHTTP {
			a.HTTP = httpAudit(cloudHTTP, r.Method)
			if authErr == nil {
				a.HTTP.Signature = "verified"
				a.HTTP.Domain = c.Domain
			} else {
				a.HTTP.Signature = "unverified"
				a.RequestID, a.Visitor = "", ""
			}
		}
		if !allowed {
			a.Status = status
			a.HTTP.finish(started)
		}
		auditErr := e.recordLocked(a)
		var ctx context.Context
		var cancel context.CancelFunc
		var id uint64
		if allowed && auditErr == nil {
			timeout := 15 * time.Minute
			if endpoint != nil {
				timeout = time.Duration(endpoint.TimeoutSeconds) * time.Second
			}
			ctx, cancel = context.WithTimeout(r.Context(), timeout)
			e.sequence++
			id = e.sequence
			lease := accessLease{cancel: cancel}
			if endpoint != nil {
				lease.endpoint = endpoint.ID
			}
			e.active[id] = lease
		}
		e.mu.Unlock()
		if auditErr != nil {
			http.Error(w, "audit storage unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			http.Error(w, "denied by local edge access policy", status)
			return
		}
		defer func() { cancel(); e.mu.Lock(); delete(e.active, id); e.mu.Unlock() }()
		rw := &auditWriter{ResponseWriter: w, engine: e, ctx: ctx, application: isHTTP}
		r = r.WithContext(ctx)
		if permission == "deploy" && !isAdmin {
			if err := guardDocker(r); err != nil {
				http.Error(rw, "container specification requires local admin permission", http.StatusForbidden)
				a.Decision = "deny"
				a.Status = http.StatusForbidden
				_ = e.record(a)
				return
			}
		}
		if ctx.Err() != nil {
			http.Error(w, "access revoked", http.StatusForbidden)
			a.Decision = "revoked"
			a.Status = http.StatusForbidden
			a.HTTP.finish(started)
			_ = e.record(a)
			return
		}
		if endpoint != nil {
			e.proxyHTTP(rw, r, *endpoint, proxyPath, c)
		} else {
			next.ServeHTTP(rw, r)
		}
		a.Decision = "complete"
		a.Status = rw.status
		if a.Status == 0 {
			a.Status = http.StatusOK
		}
		a.HTTP.finish(started)
		_ = e.record(a) // a write failure makes all following operations fail closed
	})
}

type auditWriter struct {
	application bool
	http.ResponseWriter
	status int
	engine *Engine
	ctx    context.Context
}

func (w *auditWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *auditWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *auditWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(b)
}
func (w *auditWriter) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }
func (w *auditWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.status = http.StatusSwitchingProtocols
	w.engine.mu.Lock()
	if w.ctx.Err() != nil {
		w.engine.mu.Unlock()
		conn.Close()
		return nil, nil, errors.New("access revoked")
	}
	w.engine.connections[conn] = w.application
	w.engine.mu.Unlock()
	tracked := &trackedConn{Conn: conn, engine: w.engine}
	go func() { <-w.ctx.Done(); tracked.Close() }()
	return tracked, rw, nil
}

type trackedConn struct {
	net.Conn
	engine *Engine
}

func (c *trackedConn) Close() error {
	c.engine.mu.Lock()
	delete(c.engine.connections, c.Conn)
	c.engine.mu.Unlock()
	return c.Conn.Close()
}

// localManagementPeer trusts only the TCP peer, never forwarding headers.
// This listener is separate from the signed cloud tunnel and application HTTPS.
func localManagementPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback()
}

func (e *Engine) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localManagementPeer(r.RemoteAddr) {
			http.Error(w, "LAN source required", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.Method == "GET" && (r.URL.Path == "/" || r.URL.Path == "/app.js" || r.URL.Path == "/style.css") {
			serveUI(w, r)
			return
		}
		if r.URL.Path == "/api/integrations/redeem" {
			e.integrationRedeem(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/integration/") {
			e.integrated(w, r)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/local-sign-in":
			e.localLoginStart(w, r)
			return
		case "POST /api/local-sign-in/finish":
			e.localLoginFinish(w, r)
			return
		}
		// No cookie authentication or CORS. Cross-origin forms cannot supply a bearer token.
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		hash := sha256.Sum256([]byte(token))
		recovery := subtle.ConstantTimeCompare(hash[:], e.adminHash[:]) == 1
		if r.URL.Path == "/api/device-authenticator" && recovery {
			e.configureDeviceAuthenticator(w, r)
			return
		}
		localContext, localSession := e.localSessionContext(r.Context(), token)
		if localSession {
			r = r.WithContext(localContext)
		}
		if !localSession && !recovery {
			e.mu.Lock()
			if time.Since(e.adminWindow.start) >= time.Minute {
				e.adminWindow = window{start: time.Now()}
			}
			e.adminWindow.count++
			if e.adminWindow.count <= 30 {
				_ = e.recordLocked(Audit{Actor: "unverified", Action: "local.login", Target: "local-ui", Decision: "deny"})
			}
			e.mu.Unlock()
			http.Error(w, "invalid local admin token", http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/api/lan":
			e.lanAdmin(w, r)
		case r.URL.Path == "/api/integrations":
			e.integrationOwner(w, r)
		case r.URL.Path == "/api/session" && r.Method == "DELETE":
			e.mu.Lock()
			delete(e.localSessions, secretHash(token))
			e.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/session" && r.Method == "POST":
			if err := e.record(Audit{Actor: "local-admin", Action: "local.login", Target: "local-ui", Decision: "allow"}); err != nil {
				http.Error(w, "audit unavailable", 503)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/policy" && r.Method == "GET":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(e.Policy())
		case r.URL.Path == "/api/policy" && r.Method == "PUT":
			var p Policy
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				http.Error(w, "invalid policy JSON", 400)
				return
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				http.Error(w, "unexpected policy data", 400)
				return
			}
			if err := e.updateAs(p, adminActor(r)); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(e.Policy())
		case r.URL.Path == "/api/bindings":
			e.bindingAdmin(w, r)
		case r.URL.Path == "/api/audit" && r.Method == "GET":
			if err := e.record(Audit{Actor: "local-admin", Action: "audit.export", Target: "audit", Decision: "allow"}); err != nil {
				http.Error(w, "audit unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Disposition", `attachment; filename="edge-audit.jsonl"`)
			// Open under the rotation lock, then stream a bounded snapshot outside it.
			e.mu.Lock()
			var readers []*os.File
			var sizes []int64
			for i := 5; i >= 0; i-- {
				name := "audit.jsonl"
				if i > 0 {
					name += fmt.Sprintf(".%d", i)
				}
				if f, err := os.Open(filepath.Join(e.dir, name)); err == nil {
					if info, err := f.Stat(); err == nil {
						readers = append(readers, f)
						sizes = append(sizes, info.Size())
					} else {
						f.Close()
					}
				}
			}
			e.mu.Unlock()
			defer func() {
				for _, f := range readers {
					f.Close()
				}
			}()
			for i, f := range readers {
				if _, err := io.CopyN(w, f, sizes[i]); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
}
