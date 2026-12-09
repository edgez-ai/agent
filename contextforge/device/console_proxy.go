package accesscontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
)

func reviewedCIDRs(values, proposed []string) ([]string, error) {
	if len(values) > 32 {
		return nil, errors.New("use at most 32 allowed networks")
	}
	if len(values) == 0 && len(proposed) > 0 {
		return nil, errors.New("this proposal requires an IP restriction")
	}
	prefixes := make([]netip.Prefix, 0, len(proposed))
	for _, value := range proposed {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("invalid network in proposal")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	ranges := make([]string, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("enter an IPv4 or IPv6 network in CIDR notation")
		}
		prefix = prefix.Masked()
		allowed := len(prefixes) == 0
		for _, parent := range prefixes {
			if parent.Bits() <= prefix.Bits() && parent.Contains(prefix.Addr()) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, errors.New("allowed networks must be within the proposal's IP ranges")
		}
		if !seen[prefix] {
			ranges = append(ranges, prefix.String())
			seen[prefix] = true
		}
	}
	return ranges, nil
}

func (e *Engine) recentDeviceAudit(w http.ResponseWriter) {
	const limit = 100
	const fileTail = 512 << 10
	type snapshot struct {
		file *os.File
		size int64
	}
	var files []snapshot
	e.mu.Lock()
	for i := 0; i <= 5; i++ {
		name := "audit.jsonl"
		if i > 0 {
			name += fmt.Sprintf(".%d", i)
		}
		f, err := os.Open(filepath.Join(e.dir, name))
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			continue
		}
		files = append(files, snapshot{f, info.Size()})
	}
	e.mu.Unlock()
	defer func() {
		for _, f := range files {
			f.file.Close()
		}
	}()
	entries := make([]Audit, 0, limit)
	for _, f := range files {
		start := max(0, f.size-fileTail)
		data, err := io.ReadAll(io.NewSectionReader(f.file, start, f.size-start))
		if err != nil {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return
		}
		if start > 0 {
			_, data, _ = bytes.Cut(data, []byte("\n"))
		}
		lines := bytes.Split(data, []byte("\n"))
		for i := len(lines) - 1; i >= 0 && len(entries) < limit; i-- {
			var entry Audit
			if json.Unmarshal(lines[i], &entry) == nil && (entry.Action != "console.GET" || entry.Decision == "deny") {
				entries = append(entries, entry)
			}
		}
		if len(entries) == limit {
			break
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries)
}

const caddyLANSocket = "/run/edgez-caddy/backend/lan.sock"

func listenLAN(address string) (net.Listener, error) {
	if os.Getenv("EDGEZ_CONSOLE_CADDY") != "true" {
		return net.Listen("tcp", address)
	}
	if err := os.Remove(caddyLANSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: caddyLANSocket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chown(caddyLANSocket, 0, 10003); err == nil {
		err = os.Chmod(caddyLANSocket, 0660)
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func caddyLANPeer(r *http.Request) (string, bool) {
	// Only the Caddy UID can traverse the backend directory and open its socket.
	// Caddy replaces this header with the immediate IP before forwarding.
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.UnixAddr); ok && local.Name == caddyLANSocket {
		peer := r.Header.Get("X-Edgez-Caddy-Peer")
		r.Header.Del("X-Edgez-Caddy-Peer")
		return peer, true
	}
	r.Header.Del("X-Edgez-Caddy-Peer")
	return "", false
}
