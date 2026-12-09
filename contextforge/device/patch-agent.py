"""Install the unified console in the pinned EdgeZ agent checkout."""
from pathlib import Path
import shutil
import sys

source = Path(sys.argv[1]) / "accesscontrol"


def replace(path, old, new):
    file = source / path
    content = file.read_text()
    if content.count(old) != 1:
        raise ValueError(f"Unexpected agent source in {path}")
    file.write_text(content.replace(old, new))


replace("engine.go", "serveUI(w, r)\n\t\t\treturn", "http.NotFound(w, r)\n\t\t\treturn")
(source / "ui.go").unlink()
shutil.rmtree(source / "ui")
replace("start.go", '\t"strings"\n', "")
replace("start.go", '// Start is deliberately separate from the tunneled API listener. The admin\n'
        '// token is read from a local secret file, never from cloud-controlled headers.',
        '// Start serves the console and the loopback ContextForge authorization bridge.')
replace("start.go", """	tokenFile := os.Getenv("EDGEZ_ACCESS_ADMIN_TOKEN_FILE")
	if tokenFile == "" {
		return nil, errors.New("EDGEZ_ACCESS_ADMIN_TOKEN_FILE is required")
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	e, err := Open(filepath.Join(dataPath, "edgez-access"), audience, strings.TrimSpace(string(b)))""",
        '	e, err := openEngine(filepath.Join(dataPath, "edgez-access"), audience, nil)')
replace("start.go", "Handler: e.AdminHandler(),", "Handler: deviceConsole(consoleOrigin, uiUpstream, true),")
replace("engine.go", "adminHash     [32]byte", "adminHash     *[32]byte")
replace("engine.go", '	if err := os.MkdirAll(dir, 0700); err != nil {', """	hash := sha256.Sum256([]byte(adminToken))
	return openEngine(dir, audience, &hash)
}

func openEngine(dir, audience string, adminHash *[32]byte) (*Engine, error) {
	if audience == "" {
		return nil, errors.New("EDGE_ID must be set")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {""")
replace("engine.go", "adminHash: sha256.Sum256([]byte(adminToken))", "adminHash: adminHash")
replace("start.go", "listener, err := net.Listen", '''consoleOrigin, err := configuredConsoleOrigin()
	if err != nil {
		e.Close()
		return nil, err
	}
	if cert == "" || key == "" {
		e.Close()
		return nil, errors.New("ContextForge console requires TLS")
	}
	listener, err := net.Listen''')
replace("engine.go", "if subtle.ConstantTimeCompare(hash[:], e.adminHash[:]) != 1 {",
        "if r.Context().Value(consoleAdminContext{}) == nil && (e.adminHash == nil || subtle.ConstantTimeCompare(hash[:], e.adminHash[:]) != 1) {")
replace("start.go", "SetCurrent(e)", """mcp, err := net.Listen("tcp", ":4444")
	if err != nil {
		_ = listener.Close()
		_ = e.Close()
		return nil, err
	}
	deviceAPI, err := net.Listen("tcp", "127.0.0.1:9083")
	if err != nil {
		_ = listener.Close()
		_ = mcp.Close()
		_ = e.Close()
		return nil, err
	}
	if os.Getenv("EDGEZ_CONSOLE_PUBLIC") == "true" {
		ingress, err := net.Listen("tcp", "127.0.0.1:9082")
		if err != nil {
			_ = listener.Close()
			_ = mcp.Close()
			_ = deviceAPI.Close()
			_ = e.Close()
			return nil, err
		}
		go serveConsole(ingress, deviceConsole(consoleOrigin, uiUpstream, false))
	}
	go serveConsole(deviceAPI, consoleDeviceAPI(e, consoleIdentity))
	go serveFinanceTransport(mcp)
	SetCurrent(e)""")
shutil.copyfile(Path(__file__).with_name("console.go"), source / "device_console.go")
shutil.copyfile(Path(__file__).with_name("console_test.go"), source / "device_console_test.go")

# Reuse the versioned policy transaction for endpoint review and its audit events.
replace("engine.go", 'type Audit struct {', '''type Audit struct {
	PreviousCIDRs *[]string `json:"previousCidrs,omitempty"`
	CIDRs         *[]string `json:"cidrs,omitempty"`''')
replace("engine.go", 'func (e *Engine) updateAs(p Policy, actor string) error {', '''func (e *Engine) updateAs(p Policy, actor string) error {
	return e.updateAudited(p, Audit{Actor: actor, Action: "policy.update", Target: "local-policy"})
}

func (e *Engine) updateAudited(p Policy, event Audit) error {''')
replace("engine.go", 'if err := e.recordLocked(Audit{Actor: actor, Action: "policy.update", Target: "local-policy", Decision: "begin"}); err != nil {',
        'event.Decision = "begin"\n\tif err := e.recordLocked(event); err != nil {')
replace("engine.go", 'return e.recordLocked(Audit{Actor: actor, Action: "policy.update", Target: "local-policy", Decision: "complete"})',
        'event.Decision = "complete"\n\treturn e.recordLocked(event)')
replace("engine.go", 'if err := e.Update(p); err != nil {', 'if err := e.updateAs(p, adminActor(r)); err != nil {')
replace("bindings.go", 'Revision uint64 `json:"revision"`', '''Revision uint64 `json:"revision"`
		CIDRs *[]string `json:"cidrs"`
		Reject bool `json:"reject"`''')
replace("bindings.go", 'if dec.Decode(&decision) != nil {', 'if dec.Decode(&decision) != nil || dec.Decode(new(any)) != io.EOF {')
replace("bindings.go", '''			endpoints := p.Endpoints[:0]
			for _, ep := range p.Endpoints {
				if ep.ID != b.ID {
					endpoints = append(endpoints, ep)
				}
			}
			p.Endpoints = endpoints
			if decision.Approve {
				p.Endpoints = append(p.Endpoints, b.Endpoint)
			}
			action := "binding.revoke"
			if decision.Approve {
				action = "binding.approve"
			}
			if err = e.record(Audit{Actor: adminActor(r), Action: action, Target: b.Domain, Decision: "begin"}); err != nil {
				http.Error(w, "audit unavailable", 503)
				return
			}
			if err = e.updateAs(p, adminActor(r)); err != nil {''', '''			var active *Endpoint
			for i := range p.Endpoints {
				if p.Endpoints[i].ID == b.ID {
					active = &p.Endpoints[i]
					break
				}
			}
			if remove && active != nil && r.Context().Value(consoleAdminContext{}) != nil {
				http.Error(w, "revoke the approved endpoint before removing its request", 409)
				return
			}
			event := Audit{Actor: adminActor(r), Action: "binding.revoke", Target: b.Domain + b.BasePath, RequestID: b.ID}
			if active != nil {
				previous := active.CIDRs
				event.PreviousCIDRs = &previous
			}
			if decision.Approve {
				endpoint := b.Endpoint
				event.Action = "binding.approve"
				if b.Status == "approved" && active != nil {
					endpoint = *active
					event.Action = "binding.networks.update"
				}
				if decision.CIDRs != nil {
					ranges, validationErr := reviewedCIDRs(*decision.CIDRs, b.Endpoint.CIDRs)
					if validationErr != nil {
						http.Error(w, validationErr.Error(), 400)
						return
					}
					endpoint.CIDRs = ranges
				}
				event.CIDRs = &endpoint.CIDRs
				if active != nil {
					for i := range p.Endpoints {
						if p.Endpoints[i].ID == b.ID {
							p.Endpoints[i] = endpoint
							break
						}
					}
				} else {
					p.Endpoints = append(p.Endpoints, endpoint)
				}
			} else {
				p.Endpoints = slices.DeleteFunc(p.Endpoints, func(ep Endpoint) bool { return ep.ID == b.ID })
				if remove {
					event.Action = "binding.reject"
				}
			}
			if err = e.updateAudited(p, event); err != nil {''')
replace("bindings.go", '\t"reflect"\n', '\t"reflect"\n\t"slices"\n')
for name in ("console_proxy.go", "console_proxy_test.go"):
    shutil.copyfile(Path(__file__).with_name(name), source / ("device_" + name))

replace("start.go", 'listener, err := net.Listen("tcp", addr)', '''if os.Getenv("EDGEZ_CONSOLE_CADDY") == "true" {
		addr = "127.0.0.1:9084"
	}
	listener, err := net.Listen("tcp", addr)''')
replace("start.go", 'if cert != "" && key != "" {', 'if os.Getenv("EDGEZ_CONSOLE_CADDY") != "true" && cert != "" && key != "" {')
replace("lan.go", 'listener, err := net.Listen("tcp", addr)', 'listener, err := listenLAN(addr)')
replace("lan.go", 'go func() { _ = server.ServeTLS(listener, "", "") }()', '''go func() {
		if listener.Addr().Network() == "unix" {
			_ = server.Serve(listener)
		} else {
			_ = server.ServeTLS(listener, "", "")
		}
	}()''')
replace("lan.go", 'if r.TLS == nil || !canonicalRequestPath(r.URL) {', '''peer, fromCaddy := caddyLANPeer(r)
	if (!fromCaddy && r.TLS == nil) || !canonicalRequestPath(r.URL) {''')
replace("lan.go", 'if host != strings.ToLower(r.TLS.ServerName) {', 'if !fromCaddy && host != strings.ToLower(r.TLS.ServerName) {')
replace("lan.go", '''ip, _, err := net.SplitHostPort(r.RemoteAddr)
	address, parseErr := netip.ParseAddr(ip)
	if err != nil || parseErr != nil || (!address.IsPrivate() && !address.IsLoopback()) {''', '''if !fromCaddy {
		peer, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	address, parseErr := netip.ParseAddr(peer)
	address = address.Unmap()
	if parseErr != nil || (!address.IsPrivate() && !address.IsLoopback()) {''')
replace("bindings.go", '''	if r.Method == "DELETE" {
		decision.Approve = false
	}''', '''	remove := r.Method == "DELETE" || decision.Reject
	if remove {
		decision.Approve = false
	}''')
replace("bindings.go", 'if r.Method == "DELETE" {\n\t\t\t\te.mu.Lock()', 'if remove {\n\t\t\t\te.mu.Lock()')
for decision in ("begin", "allow"):
    replace("lan.go", f'Actor: "local-admin", Action: "lan.configure", Target: route.Domain, Decision: "{decision}"',
            f'Actor: adminActor(r), Action: "lan.configure", Target: route.Domain, Decision: "{decision}"')

# Serialize device decisions covering both the policy and proposal stores.
replace("engine.go", "type Engine struct {", "type Engine struct {\n\tbindingDecisionMu sync.Mutex")
replace("bindings.go", "func (e *Engine) bindingAdmin(w http.ResponseWriter, r *http.Request) {", """func (e *Engine) bindingAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		e.bindingDecisionMu.Lock()
		defer e.bindingDecisionMu.Unlock()
	}""")
# Recheck CIDRs and approval under the same lock used to create the LAN lease.
replace("lan.go", """func (e *Engine) localEndpoint(route lanRoute) (Endpoint, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ep := range e.policy.Endpoints {""", """func (e *Engine) localEndpoint(route lanRoute) (Endpoint, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.localEndpointLocked(route)
}

func (e *Engine) localEndpointLocked(route lanRoute) (Endpoint, bool) {
	for _, ep := range e.policy.Endpoints {""")
replace("lan.go", '\tep, ok := e.localEndpoint(*route)\n\tif !ok {',
        '\te.mu.Lock()\n\tep, ok := e.localEndpointLocked(*route)\n\tif !ok {\n\t\te.mu.Unlock()')
replace("lan.go", '\te.mu.Lock()\n\tallowed := e.endpointAllowedLocked', '\tallowed := e.endpointAllowedLocked')
replace("lan.go", '''if _, ok := e.localEndpoint(route); !ok {
		http.Error(w, "approve this public root domain/container binding locally first", 403)''',
        '''if _, ok := e.localEndpoint(route); route.Enabled && !ok {
		http.Error(w, "approve this public root domain/container binding locally first", 403)''')
replace("lan.go", '\tif len(route.BrokerToken) != 64 || !regexp.MustCompile', '''	if !route.Enabled && index < 0 {
		e.lanMu.Unlock()
		http.Error(w, "enable an approved new LAN route first", 400)
		return
	}
	if len(route.BrokerToken) != 64 || !regexp.MustCompile''')
