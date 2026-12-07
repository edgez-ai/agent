package accesscontrol

import (
	"context"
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
	tokenFile := os.Getenv("EDGEZ_ACCESS_ADMIN_TOKEN_FILE")
	if tokenFile == "" {
		return nil, errors.New("EDGEZ_ACCESS_ADMIN_TOKEN_FILE is required")
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	e, err := Open(filepath.Join(dataPath, "edgez-access"), audience, strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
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
	cert, key := os.Getenv("EDGEZ_ACCESS_UI_CERT"), os.Getenv("EDGEZ_ACCESS_UI_KEY")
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
			for _, cancel := range e.active {
				cancel()
			}
			for conn := range e.connections {
				conn.Close()
			}
			e.mu.Unlock()
		}
	}()
	return e, nil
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
	if e.policy.RemoteEnabled && slices.Contains(e.policy.BackgroundPermissions, permission) && (permission != "deploy" || slices.Contains(e.policy.BackgroundPermissions, "admin")) {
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
	e.active[id] = cancel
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
