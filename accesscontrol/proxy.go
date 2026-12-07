package accesscontrol

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

func (e *Engine) endpointAllowedLocked(ep Endpoint, c edgeaccess.Claims, r *http.Request, targetPath string, status *int) bool {
	if c.Domain != "" && ep.Binding == nil {
		return false
	}
	if ep.Binding != nil && (c.BasePath != ep.Binding.BasePath || c.Domain != ep.Binding.Domain || c.Public != ep.Binding.Public || c.Visitor == "") {
		return false
	}
	if !ep.Enabled || ep.RequireHTTPS && !c.HTTPS || !slices.Contains(ep.Methods, r.Method) {
		return false
	}
	matched := false
	for _, principal := range ep.Principals {
		if principalMatches(principal, c) {
			matched = true
		}
	}
	if !matched {
		return false
	}
	for _, prefix := range ep.DenyPaths {
		if pathMatches(prefix, targetPath) {
			return false
		}
	}
	matched = false
	for _, prefix := range ep.AllowPaths {
		if pathMatches(prefix, targetPath) {
			matched = true
		}
	}
	if !matched {
		return false
	}
	if len(ep.CIDRs) > 0 {
		ip, err := netip.ParseAddr(c.ClientIP)
		if err != nil {
			return false
		}
		matched = false
		for _, value := range ep.CIDRs {
			prefix, err := netip.ParsePrefix(value)
			if err == nil && prefix.Contains(ip.Unmap()) {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	if r.ContentLength > ep.MaxBodyBytes {
		*status = http.StatusRequestEntityTooLarge
		return false
	}
	w := e.limits[ep.ID]
	if time.Since(w.start) >= time.Minute {
		w = window{start: time.Now()}
	}
	if w.count >= ep.RatePerMinute {
		*status = http.StatusTooManyRequests
		return false
	}
	w.count++
	e.limits[ep.ID] = w
	return true
}

func (e *Engine) proxyHTTP(w http.ResponseWriter, r *http.Request, ep Endpoint, targetPath string, claims edgeaccess.Claims) {
	origin := ep.Upstream
	if ep.Container != nil {
		var err error
		origin, err = e.containerOrigin(r.Context(), *ep.Container)
		if err != nil {
			http.Error(w, "approved container unavailable", 503)
			return
		}
	}
	target, _ := url.Parse(origin) // validated before persistence
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = targetPath
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			// Neither the edge credential nor the cloud browser session reaches an app.
			for name := range pr.Out.Header {
				lower := strings.ToLower(name)
				localLAN, _ := r.Context().Value(localLANKey{}).(bool)
				if (lower == "authorization" && !localLAN) || (lower == "cookie" && ep.Binding == nil) || lower == "forwarded" || lower == "x-api-key" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-portainer") || strings.HasPrefix(lower, "x-edgez-") || strings.HasPrefix(lower, "geoip-") {
					pr.Out.Header.Del(name)
				}
			}
			if ep.Binding != nil {
				pr.Out.Host = ep.Binding.Domain
				pr.Out.Header.Set("X-Forwarded-For", claims.ClientIP)
				pr.Out.Header.Set("X-Forwarded-Host", ep.Binding.Domain)
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
				pr.Out.Header.Set("X-Forwarded-Prefix", ep.Binding.BasePath)
				pr.Out.Header.Set("X-Edgez-Client-IP", claims.ClientIP)
				if claims.Geo != nil {
					pr.Out.Header.Set("X-Edgez-Geo-Country", claims.Geo.CountryCode)
					pr.Out.Header.Set("X-Edgez-Geo-City", claims.Geo.City)
					pr.Out.Header.Set("X-Edgez-Geo-Source", claims.Geo.Source)
				}
			}
		},
		Transport: &http.Transport{
			Proxy:                 nil, // never inherit an environment proxy for a locally approved target
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: time.Duration(ep.TimeoutSeconds) * time.Second,
			DisableKeepAlives:     true,
		},
		ModifyResponse: func(resp *http.Response) error {
			if ep.Binding == nil {
				resp.Header.Del("Set-Cookie")
			}
			if location := resp.Header.Get("Location"); location != "" {
				redirect, err := url.Parse(location)
				if err != nil {
					return errors.New("invalid upstream redirect")
				}
				base := *target
				base.Path = targetPath
				resolved := base.ResolveReference(redirect)
				publicRedirect := ep.Binding != nil && strings.EqualFold(resolved.Host, ep.Binding.Domain) && (resolved.Scheme == "https" || resolved.Scheme == "http")
				// External callbacks stay denied unless the device owner approved
				// this exact source method/path and HTTPS destination. Cloud
				// proposals do not mutate an existing local policy approval.
				if ep.Binding != nil && resolved.User == nil && resolved.Fragment == "" && safePath(resolved.Path) {
					for _, rule := range ep.Redirects {
						allowed, err := url.Parse(rule.URL)
						if err == nil && r.Method == rule.Method && targetPath == rule.Path &&
							resolved.Scheme == "https" && strings.EqualFold(resolved.Host, allowed.Host) &&
							resolved.Path == allowed.Path && resolved.RawPath == allowed.RawPath {
							resp.Header.Set("Location", resolved.String())
							return nil
						}
					}
				}
				if (!publicRedirect && (resolved.Scheme != target.Scheme || resolved.Host != target.Host)) || resolved.User != nil || !safePath(resolved.Path) {
					return errors.New("redirect leaves approved endpoint")
				}
				resolved.Scheme = ""
				resolved.Host = ""
				resp.Header.Set("Location", resolved.String())
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "local upstream unavailable", http.StatusBadGateway)
		},
	}
	r.Body = http.MaxBytesReader(w, r.Body, ep.MaxBodyBytes)
	// Buffer bounded request bodies so chunked requests cannot partially reach an
	// upstream before exceeding the configured limit.
	if r.Body != nil && r.Body != http.NoBody {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request body exceeds limit or is unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	proxy.ServeHTTP(w, r)
}
