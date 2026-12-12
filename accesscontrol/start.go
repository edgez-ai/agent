package accesscontrol

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Start is deliberately separate from the tunneled API listener. The admin
// token is read from a local secret file, never from cloud-controlled headers.
func Start(dataPath, audience string) (*Engine, error) {
	policyDir := filepath.Join(dataPath, "edgez-access")
	if os.Getenv("EDGEZ_ACCESS_CLOUD_ONLY") == "enabled" {
		return startCloudOnly(policyDir, audience)
	}
	tokenFile := os.Getenv("EDGEZ_ACCESS_ADMIN_TOKEN_FILE")
	cert, key := os.Getenv("EDGEZ_ACCESS_UI_CERT"), os.Getenv("EDGEZ_ACCESS_UI_KEY")
	if os.Getenv("EDGEZ_ACCESS_AUTO_PROVISION") == "enabled" {
		var err error
		tokenFile, cert, key, err = provisionLocalManagement(policyDir, tokenFile, cert, key)
		if err != nil {
			return nil, err
		}
	}
	if tokenFile == "" {
		return nil, errors.New("EDGEZ_ACCESS_ADMIN_TOKEN_FILE is required")
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	e, err := Open(policyDir, audience, strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	if e.policy.Revision == 0 && os.Getenv("EDGEZ_ACCESS_AUTO_PROVISION") == "enabled" {
		principal, publicKey := os.Getenv("EDGEZ_ACCESS_CLOUD_PRINCIPAL"), os.Getenv("EDGEZ_ACCESS_CLOUD_KEY")
		if principal != "" || publicKey != "" {
			if principal == "" || publicKey == "" {
				e.Close()
				return nil, errors.New("Cloud enrollment requires both the signing key and management principal")
			}
			if err := e.Update(Policy{RemoteEnabled: true, CloudPublicKey: publicKey, ManagementPrincipal: principal}); err != nil {
				e.Close()
				return nil, err
			}
		}
	}
	addr := os.Getenv("EDGEZ_ACCESS_UI_ADDR")
	if addr == "" {
		addr = "0.0.0.0:9081"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		e.Close()
		return nil, err
	}
	if cert != "" || key != "" {
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			e.Close()
			return nil, err
		}
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && (cert == "" || key == "") {
		e.Close()
		return nil, errors.New("non-loopback admin listener requires EDGEZ_ACCESS_UI_CERT and EDGEZ_ACCESS_UI_KEY")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		e.Close()
		return nil, err
	}
	if err = e.startLAN(); err != nil {
		_ = listener.Close()
		_ = e.Close()
		return nil, err
	}
	SetCurrent(e)
	server := &http.Server{Handler: e.AdminHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
	go func() {
		var serveErr error
		if cert != "" && key != "" {
			serveErr = server.ServeTLS(listener, cert, key)
		} else {
			serveErr = server.Serve(listener)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			// A dead local management UI must not leave cloud management enabled.
			e.mu.Lock()
			e.policy.RemoteEnabled = false
			for _, lease := range e.active {
				lease.cancel()
			}
			for conn := range e.connections {
				conn.Close()
			}
			e.mu.Unlock()
		}
	}()
	return e, nil
}

func startCloudOnly(policyDir, audience string) (*Engine, error) {
	principal := os.Getenv("EDGEZ_ACCESS_CLOUD_PRINCIPAL")
	key := os.Getenv("EDGEZ_ACCESS_CLOUD_KEY")
	if principal == "" || key == "" {
		return nil, errors.New("cloud-only management requires a signing key and management principal")
	}
	engine, err := Open(policyDir, audience, rand.Text()+rand.Text())
	if err != nil {
		return nil, err
	}
	policy := engine.Policy()
	if policy.CloudPublicKey != "" && policy.CloudPublicKey != key {
		_ = engine.Close()
		return nil, errors.New("cloud-only signing key differs from the persisted policy")
	}
	if policy.CloudPublicKey == "" || policy.ManagementPrincipal != principal || !policy.RemoteEnabled {
		policy.CloudPublicKey = key
		policy.ManagementPrincipal = principal
		policy.RemoteEnabled = true
		if err := engine.Update(policy); err != nil {
			_ = engine.Close()
			return nil, err
		}
	}
	engine.cloudOnly = true
	if err := engine.startLAN(); err != nil {
		_ = engine.Close()
		return nil, err
	}
	SetCurrent(engine)
	return engine, nil
}

func Wrap(next http.Handler) http.Handler {
	if e := current.Load(); e != nil {
		return e.Wrap(next)
	}
	return next
}

// BackgroundOperation creates a revocable lease for a polled stack action.
func BackgroundOperation(permission, target string) (context.Context, func(error), error) {
	e := current.Load()
	if e == nil {
		return context.Background(), func(error) {}, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	decision := "deny"
	if e.policy.allowsBackground(permission) && (permission != "deploy" || slices.Contains(e.policy.BackgroundPermissions, "admin")) {
		decision = "allow"
	}
	e.sequence++
	id := e.sequence
	a := Audit{RequestID: fmt.Sprintf("background-%d-%d", time.Now().UnixNano(), id), Actor: "cloud-system", Action: permission, Target: target, Decision: decision}
	if err := e.recordLocked(a); err != nil {
		return nil, nil, err
	}
	if decision != "allow" {
		return nil, nil, errors.New("denied by local edge access policy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	e.active[id] = accessLease{cancel: cancel}
	return ctx, func(err error) {
		cancel()
		e.mu.Lock()
		defer e.mu.Unlock()
		delete(e.active, id)
		a.Decision = "complete"
		a.Status = 200
		if err != nil {
			a.Status = 500
		}
		_ = e.recordLocked(a)
	}, nil
}
