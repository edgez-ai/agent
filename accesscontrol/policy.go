// Package accesscontrol implements the locally owned boundary for cloud access.
package accesscontrol

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	edgeaccess "github.com/portainer/agent/accesscontrol/protocol"
)

var permissions = []string{"inspect", "logs", "deploy", "operate", "console", "files", "admin"}
var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var dockerProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
var dockerService = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var dockerVersion = regexp.MustCompile(`^/v[0-9]+\.[0-9]+/`)

type Grant struct {
	Principal   string   `json:"principal"` // user:<Portainer ID> or team:<Portainer ID>
	Permissions []string `json:"permissions"`
}

type BindingIdentity struct {
	Domain   string `json:"domain"`
	Public   bool   `json:"public"`
	BasePath string `json:"basePath"`
}

type ContainerTarget struct {
	Project string `json:"project"`
	Service string `json:"service"`
	Port    int    `json:"port"`
}

// RedirectRule is a device-owner approval for one application method/path and
// one external HTTPS callback. Query parameters may vary (OAuth code/state).
type RedirectRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	URL    string `json:"url"`
}

type Endpoint struct {
	Redirects      []RedirectRule   `json:"redirects,omitempty"`
	Container      *ContainerTarget `json:"container,omitempty"`
	Binding        *BindingIdentity `json:"binding,omitempty"`
	ID             string           `json:"id"`
	Enabled        bool             `json:"enabled"`
	Upstream       string           `json:"upstream"`
	Principals     []string         `json:"principals"`
	Methods        []string         `json:"methods"`
	AllowPaths     []string         `json:"allowPaths"`
	DenyPaths      []string         `json:"denyPaths"`
	CIDRs          []string         `json:"cidrs"`
	RequireHTTPS   bool             `json:"requireHTTPS"`
	RatePerMinute  int              `json:"ratePerMinute"`
	MaxBodyBytes   int64            `json:"maxBodyBytes"`
	TimeoutSeconds int              `json:"timeoutSeconds"`
}

type Policy struct {
	Revision              uint64     `json:"revision"`
	ManagementPrincipal   string     `json:"managementPrincipal"`
	AllowCloudPolicyEdits bool       `json:"allowCloudPolicyEdits"`
	RemoteReadOnly        bool       `json:"remoteReadOnly"`
	PauseBackground       bool       `json:"pauseBackground"`
	RemoteEnabled         bool       `json:"remoteEnabled"`
	CloudPublicKey        string     `json:"cloudPublicKey"`
	Grants                []Grant    `json:"grants"`
	BackgroundPermissions []string   `json:"backgroundPermissions"`
	Endpoints             []Endpoint `json:"endpoints"`
}

func (p Policy) Validate() error {
	if p.ManagementPrincipal != "" && (!strings.HasPrefix(p.ManagementPrincipal, "user:") || !validPrincipal(p.ManagementPrincipal)) {
		return errors.New("Agent management requires a specific Portainer user principal")
	}
	if p.CloudPublicKey != "" {
		if _, err := edgeaccess.PublicKey(p.CloudPublicKey); err != nil {
			return fmt.Errorf("cloud public key: %w", err)
		}
	}
	if p.RemoteEnabled && p.CloudPublicKey == "" {
		return errors.New("pin the cloud public key before enabling remote access")
	}
	validPermissions := func(values []string) bool {
		for _, v := range values {
			if !slices.Contains(permissions, v) {
				return false
			}
		}
		return true
	}
	if !validPermissions(p.BackgroundPermissions) {
		return errors.New("unknown background permission")
	}
	for _, g := range p.Grants {
		if !validPrincipal(g.Principal) || !validPermissions(g.Permissions) {
			return errors.New("invalid grant")
		}
	}
	seen := map[string]bool{}
	for _, ep := range p.Endpoints {
		if !identifier.MatchString(ep.ID) || ep.ID == "_bindings" || seen[ep.ID] {
			return errors.New("endpoint IDs must be unique alphanumeric identifiers")
		}
		seen[ep.ID] = true
		u, err := url.Parse(ep.Upstream)
		if ep.Container != nil {
			if ep.Upstream != "" || !dockerProject.MatchString(ep.Container.Project) || !dockerService.MatchString(ep.Container.Service) || ep.Container.Port < 1 || ep.Container.Port > 65535 {
				return errors.New("invalid container service or port")
			}
		} else if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
			return errors.New("upstream must be an HTTP(S) origin without credentials, path, query or fragment")
		}
		for _, principal := range ep.Principals {
			if principal != "*" && !validPrincipal(principal) {
				return errors.New("invalid endpoint principal")
			}
		}
		for _, method := range ep.Methods {
			if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "QUERY"}, method) {
				return errors.New("invalid HTTP method")
			}
		}
		for _, prefix := range append(slices.Clone(ep.AllowPaths), ep.DenyPaths...) {
			if !safePath(prefix) {
				return errors.New("invalid path prefix")
			}
		}
		if len(ep.Redirects) > 8 {
			return errors.New("too many approved redirects")
		}
		redirects := map[string]bool{}
		for _, rule := range ep.Redirects {
			key := rule.Method + " " + rule.Path + " " + rule.URL
			u, err := url.Parse(rule.URL)
			if ep.Binding == nil || !ep.RequireHTTPS || !slices.Contains(ep.Methods, rule.Method) ||
				!safePath(rule.Path) || strings.ContainsAny(rule.Path, "?%#\\") || err != nil ||
				u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
				u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.RawPath != "" ||
				!safePath(u.Path) || strings.ContainsAny(u.Host, "*\\") || redirects[key] {
				return errors.New("redirect requires one exact HTTPS callback and approved application method/path")
			}
			redirects[key] = true
		}
		for _, cidr := range ep.CIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return errors.New("invalid CIDR")
			}
		}
		if ep.RatePerMinute < 1 || ep.RatePerMinute > 60000 || ep.MaxBodyBytes < 1 || ep.MaxBodyBytes > 64<<20 || ep.TimeoutSeconds < 1 || ep.TimeoutSeconds > 300 {
			return errors.New("endpoint limits out of range")
		}
	}
	return nil
}

func validPrincipal(v string) bool {
	parts := strings.Split(v, ":")
	if len(parts) != 2 || parts[0] != "user" && parts[0] != "team" || parts[1] == "" {
		return false
	}
	for _, c := range parts[1] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func safePath(v string) bool {
	if v == "/" {
		return true
	}
	return strings.HasPrefix(v, "/") && !strings.ContainsAny(v, "%\\?#\x00\r\n") && path.Clean(v) == strings.TrimSuffix(v, "/")
}

func pathMatches(prefix, target string) bool {
	return prefix == "/" || target == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(target, strings.TrimSuffix(prefix, "/")+"/")
}

func principalMatches(principal string, c edgeaccess.Claims) bool {
	return principal == "*" || principal == c.Actor || slices.Contains(c.Teams, principal)
}

func (p Policy) allows(c edgeaccess.Claims, permission string) bool {
	if !p.RemoteEnabled {
		return false
	}
	if c.Actor == "cloud-system" {
		return slices.Contains(p.BackgroundPermissions, permission)
	}
	for _, g := range p.Grants {
		if principalMatches(g.Principal, c) && slices.Contains(g.Permissions, permission) {
			return true
		}
	}
	return false
}

// DockerPermission is deliberately allowlisted. GET alone does not mean safe:
// archive, logs, attach and exec all have distinct permissions.
func DockerPermission(method, rawPath string) string {
	p := dockerVersion.ReplaceAllString(rawPath, "/")
	for _, version := range []string{"/v1/", "/v2/"} {
		if strings.HasPrefix(p, version) {
			p = strings.TrimPrefix(p, strings.TrimSuffix(version, "/"))
			break
		}
	}
	s := strings.Split(strings.Trim(p, "/"), "/")
	if len(s) == 0 {
		return "admin"
	}
	if s[0] == "websocket" || s[0] == "exec" || len(s) > 2 && (s[2] == "exec" || s[2] == "attach") {
		return "console"
	}
	if s[0] == "browse" || len(s) > 2 && (s[2] == "archive" || s[2] == "export") {
		return "files"
	}
	if method == "GET" && len(s) > 2 && s[2] == "logs" && slices.Contains([]string{"containers", "services", "tasks"}, s[0]) {
		return "logs"
	}
	if method == "GET" || method == "HEAD" {
		if slices.Contains([]string{"_ping", "ping", "version", "info", "events", "agents"}, s[0]) && len(s) == 1 {
			return "inspect"
		}
		if slices.Contains([]string{"containers", "images", "networks", "volumes", "services", "tasks", "nodes"}, s[0]) {
			if len(s) == 1 && slices.Contains([]string{"networks", "volumes", "services", "tasks", "nodes"}, s[0]) || len(s) == 2 && s[1] == "json" || len(s) == 3 && slices.Contains([]string{"json", "stats", "top", "changes"}, s[2]) || len(s) == 2 && slices.Contains([]string{"networks", "volumes", "services", "tasks", "nodes"}, s[0]) {
				return "inspect"
			}
		}
		return "admin"
	}
	if s[0] == "containers" && len(s) == 3 && slices.Contains([]string{"start", "stop", "restart", "kill", "pause", "unpause", "rename"}, s[2]) || method == "DELETE" && len(s) == 2 && slices.Contains([]string{"containers", "images", "networks", "volumes", "services"}, s[0]) {
		return "operate"
	}
	if method == "POST" && (len(s) == 2 && s[1] == "create" && slices.Contains([]string{"containers", "images", "networks", "volumes", "services"}, s[0]) || len(s) == 3 && s[2] == "update" && slices.Contains([]string{"containers", "services"}, s[0])) {
		return "deploy"
	}
	return "admin"
}
