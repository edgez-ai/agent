#!/usr/bin/env python3
"""Deterministic v0.3.2 integration patch; upstream source remains SHA-pinned."""
from pathlib import Path
import sys
root = Path(sys.argv[1])
device_console = "--device-console" in sys.argv[2:]
mount_prefix = "" if device_console else "/contextforge"

def change(name, old, new, count=1):
    p = root/name
    text = p.read_text()
    assert text.count(old) == count, 'Review upstream change in '+name
    p.write_text(text.replace(old,new))

(root/'src/edgez-mount.ts').write_text('''// Browser paths stay within this deployment's mount.
export const MOUNT_PREFIX: string = "__EDGEZ_MOUNT__";
export function mounted(path: string): string {
  if (!path.startsWith("/") || path.startsWith("//")) throw new Error("Invalid local UI path");
  return MOUNT_PREFIX + path;
}
export function logical(path: string): string {
  return path.startsWith(MOUNT_PREFIX + "/") ? path.slice(MOUNT_PREFIX.length) : path;
}
'''.replace('__EDGEZ_MOUNT__', mount_prefix))
if mount_prefix:
 change('vite.config.ts','  base: "/",','  base: "/contextforge/",')
imports = {
 'src/router/index.tsx': '../edgez-mount',
 'src/api/client.ts': '../edgez-mount',
 'src/auth/AuthContext.tsx': '../edgez-mount',
 'src/pages/Login.tsx': '../edgez-mount',
 'src/api/servers.ts': '../edgez-mount',
}
for name, module in imports.items():
 p=root/name
 used='mounted, logical' if name in ('src/router/index.tsx','src/api/client.ts') else 'mounted'
 p.write_text('import { '+used+' } from "'+module+'";\n'+p.read_text())
change('src/router/index.tsx','window.location.pathname + window.location.search','logical(window.location.pathname) + window.location.search',2)
change('src/router/index.tsx','window.history.replaceState(null, "", safe);','window.history.replaceState(null, "", mounted(safe));')
change('src/router/index.tsx','window.history.pushState(null, "", safe);','window.history.pushState(null, "", mounted(safe));')
change('src/api/client.ts','new URL(path, window.location.origin)','new URL(mounted(path), window.location.origin)')
change('src/api/client.ts','window.location.pathname + window.location.search','logical(window.location.pathname) + window.location.search')
change('src/api/client.ts','window.location.replace(target);','window.location.replace(mounted(target));')
change('src/auth/AuthContext.tsx','window.location.href = "/app/login";','window.location.href = mounted("/app/login");')
change('src/pages/Login.tsx','window.location.href = `/auth/sso/login?next=${encodeURIComponent(returnTo)}`;','window.location.href = mounted(`/auth/sso/login?next=${encodeURIComponent(returnTo)}`);')
change('src/api/servers.ts','authWindow.location.href = `/oauth/authorize/${validId}?popup=true&nonce=${encodeURIComponent(nonce)}`;','authWindow.location.href = mounted(`/oauth/authorize/${validId}?popup=true&nonce=${encodeURIComponent(nonce)}`);')
if mount_prefix:
 change('server/src/routes/proxy/oauth-callback-url.ts','${resolvePublicOrigin(request)}/oauth/callback','${resolvePublicOrigin(request)}/contextforge/oauth/callback')
(root/'.dockerignore').write_text((root/'.dockerignore').read_text()+'\n!LICENSE\n')
# Runtime uses the upstream session and CSRF implementation unchanged. Only the
# existing ERP frontend rebases response cookie paths and redirects.
p=root/'Dockerfile'
p.write_text(p.read_text()+'''\nCOPY --chown=1001:0 LICENSE /licenses/contextforge-web-ui-LICENSE
COPY --chown=1001:0 THIRD-PARTY-NOTICES /licenses/contextforge-web-ui-THIRD-PARTY-NOTICES
ARG VCS_REF
LABEL org.opencontainers.image.source="https://github.com/edgez-ai/agent" \\
      org.opencontainers.image.revision="${VCS_REF}" \\
      ai.edgez.contextforge.ui.version="0.3.2" \\
      ai.edgez.contextforge.ui.upstream="48fa90958f18655ec4a18ecfa3398308f7f69a2d"
''')
print(f'Applied UI routing at {mount_prefix or "/"}; upstream auth/CSRF retained')

# Reviewable product additions live outside the pinned upstream tree.
import shutil
for source in (Path(__file__).parent/'overlay').rglob('*'):
 if source.is_file():
  target=root/source.relative_to(Path(__file__).parent/'overlay')
  target.parent.mkdir(parents=True,exist_ok=True)
  shutil.copyfile(source,target)
p='src/components/gateways/VirtualServerDetailsPanel.tsx'
change(p,'type TopTab = "components" | "test";', 'type TopTab = "components" | "test" | "audit";')
change(p,'import { useQuery } from "@/hooks/useQuery";', 'import { useQuery } from "@/hooks/useQuery";\nimport { ServerAuditStatistics } from "./ServerAuditStatistics";')
change(p,'w-[280px]', 'w-full max-w-[520px]')
change(p,'                </TabsList>', '''                  <TabsTrigger value="audit" className={SEGMENTED_TRIGGER_CLASS}>Audit and statistics</TabsTrigger>
                </TabsList>''')
change(p,'                <TabsContent value="test"', '''                <TabsContent value="audit" className="mt-8">
                  <ServerAuditStatistics key={server.id} serverId={server.id} />
                </TabsContent>
                <TabsContent value="test"''')

# First-level operational audit navigation, retaining the existing server tab.
change('src/components/layout/Sidebar.tsx','  Blocks,','  Activity,\n  Blocks,')
change('src/components/layout/Sidebar.tsx','  { labelKey: "navigation.dashboard", path: "/app/", icon: House },','  { labelKey: "navigation.dashboard", path: "/app/", icon: House },\n  { labelKey: "navigation.audit", path: "/app/audit", icon: Activity },')
change('src/App.tsx','const Gateways = lazyNamed', 'const Audit = lazyNamed(() => import("./pages/Audit"), "Audit");\nconst Gateways = lazyNamed')
change('src/App.tsx','  { path: "/app/metrics", component: Metrics },', '  { path: "/app/audit", component: Audit },\n  { path: "/app/metrics", component: Metrics },')
import json
for locale,label in [('en-US','Audit'),('es-ES','Auditoría'),('pt-BR','Auditoria')]:
 p=root/'src/i18n/locales'/locale/'navigation.json'
 messages=json.loads(p.read_text());messages['navigation.audit']=label
 p.write_text(json.dumps(messages,ensure_ascii=False,indent=2)+'\n')

# Finance settings are available only in the reviewed plugin's detail dialog.
change('src/components/plugins/PluginResults.tsx','import { useId, useMemo, memo }', 'import { FinancePolicySettings } from "./FinancePolicySettings";\nimport { useId, useMemo, memo }')
change('src/components/plugins/PluginResults.tsx','        <DialogContent>', '        <DialogContent className={plugin.name === "EdgeZFinancePolicy" ? "max-h-[85vh] overflow-y-auto sm:max-w-4xl" : undefined}>')
change('src/components/plugins/PluginResults.tsx','          {configEntries.length > 0 && (','          {plugin.name === "EdgeZFinancePolicy" && <FinancePolicySettings />}\n\n          {configEntries.length > 0 && (')

# Device management is only present in the device-console variant.
if device_console:
 change('Dockerfile', 'RUN npm run build\n\n# ---- BFF dependencies ----',
        'RUN npm run build\nCOPY --chown=1001:0 vitest.config.ts ./\n'
        'RUN npm test -- src/pages/DeviceConsoleNavigation.test.tsx src/pages/Audit.test.tsx src/components/plugins/FinancePolicySettings.test.tsx\n\n# ---- BFF dependencies ----')
 change('src/api/client.ts','headers["X-CSRF-Token"] = currentCsrfToken;',
        'headers["X-Frappe-CSRF-Token"] = currentCsrfToken;')
 change('server/src/routes/auth/sso-callback.ts',
        '          const profile = (await res.json()) as { is_admin?: unknown } | null;\n'
        '          user.is_admin = profile?.is_admin === true;',
        '          const profile = (await res.json()) as { email?: string; is_active?: boolean; is_admin?: boolean } | null;\n'
        '          if (!profile?.is_active || profile.email?.toLowerCase() !== user.email.toLowerCase()) {\n'
        '            return reply.redirect(loginErrorRedirect("gateway_access_denied", loginState.returnTo));\n'
        '          }\n'
        '          user.is_admin = profile.is_admin === true;')
 change('server/src/routes/auth/sso-callback.ts',
        '          request.log.warn({ status: res.status }, "SSO admin lookup rejected");',
        '          request.log.warn({ status: res.status }, "SSO profile rejected");\n'
        '          return reply.redirect(loginErrorRedirect("gateway_access_denied", loginState.returnTo));')
 change('server/src/routes/auth/sso-callback.ts',
        '        request.log.warn({ err }, "SSO admin lookup failed");',
        '        request.log.warn({ err }, "SSO profile lookup failed");\n'
        '        return reply.redirect(loginErrorRedirect("gateway_access_denied", loginState.returnTo));')
 change('server/src/index.ts','import appRoute from "./routes/app.js";',
        'import appRoute from "./routes/app.js";\nimport deviceAccess from "./routes/device-access.js";')
 change('server/src/index.ts','await fastify.register(catchAllProxyRoute);',
        'await fastify.register(deviceAccess);\nawait fastify.register(catchAllProxyRoute);')
 change('src/components/layout/Sidebar.tsx','  Activity,','  Activity,\n  Network,\n  ShieldCheck,')
 change('src/components/layout/Sidebar.tsx','import { useIntl }',
        'import { useAuthContext } from "@/auth/AuthContext";\nimport { useIntl }')
 change('src/components/layout/Sidebar.tsx','  hidden?: boolean;', '  hidden?: boolean;\n  adminOnly?: boolean;')
 change('src/components/layout/Sidebar.tsx','  const intl = useIntl();', '  const intl = useIntl();\n  const { user } = useAuthContext();')
 change('src/components/layout/Sidebar.tsx','.filter((item) => !item.hidden)',
        '.filter((item) => !item.hidden && (!item.adminOnly || user?.is_admin))')
 change('src/components/layout/Sidebar.tsx','  { labelKey: "navigation.audit", path: "/app/audit", icon: Activity },',
        '  { labelKey: "navigation.audit", path: "/app/audit", icon: Activity },\n'
        '  { labelKey: "navigation.dockerAccess", path: "/app/docker-access", icon: ShieldCheck, adminOnly: true },\n'
        '  { labelKey: "navigation.reverseProxy", path: "/app/reverse-proxy", icon: Network, adminOnly: true },')
 change('src/App.tsx','const Audit = lazyNamed(() => import("./pages/Audit"), "Audit");',
        'const Audit = lazyNamed(() => import("./pages/DeviceConsoleAudit"), "DeviceConsoleAudit");\n'
        'const DockerAccess = lazyNamed(() => import("./pages/DeviceAccess"), "DockerAccess");\n'
        'const ReverseProxy = lazyNamed(() => import("./pages/DeviceAccess"), "ReverseProxy");\n'
        'const LegacyDeviceAccess = lazyNamed(() => import("./pages/DeviceAccess"), "LegacyDeviceAccess");')
 change('src/App.tsx','  { path: "/app/audit", component: Audit },',
        '  { path: "/app/audit", component: Audit },\n'
        '  { path: "/app/docker-access", component: DockerAccess },\n'
        '  { path: "/app/reverse-proxy", component: ReverseProxy },\n'
        '  { path: "/app/device-access", component: LegacyDeviceAccess },')
 for locale,docker_label,proxy_label in [('en-US','Docker Access','Reverse Proxy'),
     ('es-ES','Acceso a Docker','Proxy inverso'),('pt-BR','Acesso ao Docker','Proxy reverso')]:
  p=root/'src/i18n/locales'/locale/'navigation.json'
  messages=json.loads(p.read_text())
  messages.update({'navigation.dockerAccess':docker_label,'navigation.reverseProxy':proxy_label})
  p.write_text(json.dumps(messages,ensure_ascii=False,indent=2)+'\n')
