package accesscontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	e.recentAudit(w, func(entry Audit) bool {
		return entry.Action != "console.GET" || entry.Decision == "deny"
	})
}

func (e *Engine) recentHTTPAudit(w http.ResponseWriter, transport string) {
	switch transport {
	case "", cloudHTTP, lanHTTP:
	default:
		http.Error(w, "unknown HTTP transport", http.StatusBadRequest)
		return
	}
	e.recentAudit(w, func(entry Audit) bool {
		return entry.HTTP != nil && entry.Decision != "allow" &&
			(transport == "" || transport == entry.HTTP.Transport)
	})
}

func (e *Engine) recentAudit(w http.ResponseWriter, include func(Audit) bool) {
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
			if json.Unmarshal(lines[i], &entry) == nil && include(entry) {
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
