#!/usr/bin/env python3
"""Apply the organization-only build to a clean ContextForge Web UI checkout."""
import argparse
import json
import re
import shutil
from pathlib import Path
import subprocess

REVISION = "48fa90958f18655ec4a18ecfa3398308f7f69a2d"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checkout", type=Path)
parser.add_argument("--mount-prefix", choices=("/contextforge-ui", "/console/contextforge-ui"),
                    default="/contextforge-ui")
args = parser.parse_args()
root = args.checkout
# The Docker context contains the gitlink's contents but excludes git metadata.
if (root / ".git").exists():
    revision = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    if revision != REVISION:
        parser.error(f"expected upstream Web UI revision {REVISION}")
if json.loads((root / "package.json").read_text())["version"] != "0.3.2":
    parser.error("expected ContextForge Web UI 0.3.2")


def replace(filename, old, new="", count=1):
    path = root / filename
    source = path.read_text()
    if source.count(old) != count:
        raise SystemExit(f"Review upstream changes in {filename}: expected {count} matches")
    path.write_text(source.replace(old, new))


(root / "src/organization-mount.ts").write_text(r'''// The parent Console supplies the selected organization in the frame URL.
const match = window.location.pathname.match(/^__MOUNT__\/organizations\/([A-Za-z0-9][A-Za-z0-9._-]{0,35})(?=\/|$)/);
if (!match) throw new Error("Open ContextForge from an Appwrite organization.");
export const organizationMount = match[0];
export function apiPath(path: string) {
  if (!path.startsWith("/") || path.startsWith("//")) throw new Error("Invalid ContextForge API path.");
  return `/v1/teams/${encodeURIComponent(match![1])}/contextforge/ui${path}`;
}

export function uiPath(path: string) {
  if (!path.startsWith("/") || path.startsWith("//")) throw new Error("Invalid ContextForge path.");
  return organizationMount + path;
}

export function logicalPath(path: string) {
  return path.slice(organizationMount.length);
}
'''.replace("__MOUNT__", re.escape(args.mount_prefix).replace("/", r"\/")))
replace("vite.config.ts", '  base: "/",', f'  base: "{args.mount_prefix}/",')
for filename, imports in [
    ("src/router/index.tsx", "uiPath, logicalPath"),
    ("src/api/client.ts", "apiPath, uiPath, logicalPath"),
    ("src/auth/AuthContext.tsx", "uiPath"),
    ("src/api/servers.ts", "uiPath"),
]:
    path = root / filename
    path.write_text('import { ' + imports + ' } from "../organization-mount";\n' + path.read_text())

replace("src/router/index.tsx", "window.location.pathname + window.location.search",
        "logicalPath(window.location.pathname) + window.location.search", count=2)
for method in ("replaceState", "pushState"):
    replace("src/router/index.tsx", f'window.history.{method}(null, "", safe);',
            f'window.history.{method}(null, "", uiPath(safe));')
replace("src/api/client.ts", "new URL(path, window.location.origin)", "new URL(apiPath(path), window.location.origin)")
replace("src/api/client.ts", "window.location.pathname + window.location.search",
        "logicalPath(window.location.pathname) + window.location.search")
replace("src/api/client.ts", "window.location.replace(target);", "window.location.replace(uiPath(target));")
replace("src/auth/AuthContext.tsx", 'window.location.href = "/app/login";',
        'window.location.href = uiPath("/app/login");')
replace("src/api/servers.ts",
        'authWindow.location.href = `/oauth/authorize/${validId}?popup=true&nonce=${encodeURIComponent(nonce)}`;',
        'authWindow.location.href = uiPath(`/oauth/authorize/${validId}?popup=true&nonce=${encodeURIComponent(nonce)}`);')

app = root / "src/App.tsx"
source = app.read_text()
source = source[:source.index("function SettingsTabRedirect(")] + source[source.index("type RouteDef ="):]
app.write_text(source)
for page in ("ForgotPassword", "ResetPassword", "ChangePassword"):
    replace("src/App.tsx", f'import {{ {page} }} from "./pages/{page}";\n')
replace("src/App.tsx", '''const Login = lazyNamed(() => import("./pages/Login"), "Login");
const PasswordChangeRequired = lazyNamed(
  () => import("./pages/PasswordChangeRequired"),
  "PasswordChangeRequired",
);
''', '''function OpenFromConsole() {
  return <main className="p-6">Open ContextForge from an Appwrite organization with an active session.</main>;
}
''')
for page in ("Agents", "RestApi", "Grpc", "LLMProviders", "LLMModels", "Metrics", "Observability",
             "Performance", "Maintenance", "Settings", "ServerCatalog"):
    replace("src/App.tsx", f'const {page} = lazyNamed(() => import("./pages/{page}"), "{page}");\n')
for route, page in (
    ("forgot-password", "ForgotPassword"), ("reset-password/:token", "ResetPassword"),
    ("change-password-required", "PasswordChangeRequired"), ("change-password", "ChangePassword"),
    ("agents", "Agents"), ("rest-api", "RestApi"), ("grpc", "Grpc"),
    ("users", "UsersRedirect"), ("teams", "TeamsRedirect"), ("tokens", "TokensRedirect"),
    ("llm/providers", "LLMProviders"), ("llm/models", "LLMModels"), ("metrics", "Metrics"),
    ("observability", "Observability"), ("performance", "Performance"),
    ("maintenance", "Maintenance"), ("settings", "Settings"), ("settings/:tab", "Settings"),
    ("server-catalog", "ServerCatalog"),
):
    replace("src/App.tsx", f'  {{ path: "/app/{route}", component: {page} }},\n')
replace("src/App.tsx", '  { path: "/app/login", component: Login },',
        '  { path: "/app/login", component: OpenFromConsole },')

replace("src/api/client.ts", '    "X-Requested-With": "XMLHttpRequest",',
        '    "X-Requested-With": "XMLHttpRequest",\n    "X-Appwrite-Project": "console",')

app = root / "src/App.tsx"
source = app.read_text()
start = source.index('const Dashboard = lazyNamed')
end = source.index('const Gateways = lazyNamed', start)
app.write_text(source[:start] + source[end:])
replace("src/App.tsx", '  { path: "/app/", component: Dashboard },\n')
replace("src/App.tsx", '  // Bare /app (no trailing slash) → redirect to dashboard\n  if (path === "/app") {\n    return <Redirect to="/app/" />;\n  }',
        '  if (path === "/app" || path === "/app/") {\n    return <Redirect to="/app/gateways" />;\n  }')

sidebar = root / "src/components/layout/Sidebar.tsx"
source = sidebar.read_text()
source = source[:source.index("const ECOSYSTEM_NAV_ITEMS")] + source[source.index("export function AppSidebar"): ]
start = source.index("        {/* Ecosystem Section */}")
end = source.index("    </Sidebar>", start)
source = source[:start] + "      </SidebarContent>\n" + source[end:]
sidebar.write_text(source)
for imported in ("Code", "House", "MessageSquareMore", "Settings", "Shapes", "Unplug", "SidebarFooter"):
    replace("src/components/layout/Sidebar.tsx", f"  {imported},\n")
replace("src/components/layout/Sidebar.tsx", '  { labelKey: "navigation.dashboard", path: "/app/", icon: House },\n')
replace("src/components/layout/Sidebar.tsx", 'import { AgentIcon } from "../icons/AgentIcon.tsx";\n')
replace("src/components/layout/Sidebar.tsx", 'import { TeamSwitcher } from "./TeamSwitcher";\n')
replace("src/components/layout/Sidebar.tsx", '                <TeamSwitcher />',
        '                <span className="truncate text-sm font-semibold">ContextForge</span>')
for name, path, icon in (("agents", "agents", "AgentIcon"), ("restApi", "rest-api", "Code"), ("grpc", "grpc", "Unplug")):
    replace("src/components/layout/Sidebar.tsx", f'  {{ labelKey: "navigation.{name}", path: "/app/{path}", icon: {icon}, hidden: true }},\n')
replace("src/components/layout/Sidebar.tsx", '''  {
    labelKey: "navigation.playground",
    path: "/app/playground",
    icon: MessageSquareMore,
    hidden: true,
  },
''')

replace("src/components/layout/Header.tsx", 'import { PendingInvitationsChip } from "../invitations/PendingInvitationsChip";\n')
replace("src/components/layout/Header.tsx", '        <PendingInvitationsChip />\n')
replace("src/components/layout/AppShell.tsx", 'import { PendingInvitationsProvider } from "../invitations/PendingInvitationsProvider";\n')
replace("src/components/layout/AppShell.tsx", '''      {/* App-wide, but its fetch is gated on a mounted trigger. */}
      <PendingInvitationsProvider>
        <AppSidebar />
        <SidebarInset>
          <Header />
          <div className="relative flex flex-1 flex-col gap-4 overflow-hidden p-6">{children}</div>
        </SidebarInset>
      </PendingInvitationsProvider>''', '''      <AppSidebar />
      <SidebarInset>
        <Header />
        <div className="relative flex flex-1 flex-col gap-4 overflow-hidden p-6">{children}</div>
      </SidebarInset>''')
profile = root / "src/components/layout/HeaderProfileMenu.tsx"
source = profile.read_text()
start = source.index('        <Button\n', source.index('</Select>'))
end = source.index('      </PopoverContent>', start)
profile.write_text(source[:start] + source[end:])
replace("src/components/layout/HeaderProfileMenu.tsx", "ChevronDown, LogOut, Monitor, Moon, Settings2, Sun",
        "ChevronDown, Monitor, Moon, Sun")
replace("src/components/layout/HeaderProfileMenu.tsx", 'import { useRouter } from "../../router";\n')
replace("src/components/layout/HeaderProfileMenu.tsx", "const { user, logout } = useAuth();\n  const { navigate } = useRouter();",
        "const { user } = useAuth();")

header = root / "src/components/layout/Header.tsx"
source = header.read_text()
start = source.index("interface VersionResponse")
end = source.index("  return (", start)
source = source[:start] + "export function Header() {\n" + source[end:]
start = source.index("        <HoverCard")
end = source.index("        <a", start)
header.write_text(source[:start] + source[end:])
for imports in (
    'import { useQuery } from "../../hooks/useQuery";\n',
    'import { HoverCard, HoverCardContent, HoverCardTrigger } from "../ui/hover-card";\n',
    'import { Typography } from "../ui/typography";\n',
    'import { HeaderQuickNav } from "./HeaderQuickNav";\n',
):
    replace("src/components/layout/Header.tsx", imports)
replace("src/components/layout/Header.tsx", "        <HeaderQuickNav />\n")

replace("src/pages/Servers.tsx", '''  // Initialize state based on URL parameter to avoid flicker
  const [isFormOpen, setIsFormOpen] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("openForm") === "true";
  });''', '  const [isFormOpen, setIsFormOpen] = useState(false);')
replace("src/pages/Servers.tsx", '''          {servers.length > 0 ? (''', '''          {!error && servers.length === 0 && !canCreateServer && (
            <section className="space-y-4">
              <h1 className="text-base font-semibold text-foreground">
                {intl.formatMessage({ id: "mcpServer.title" })}
              </h1>
              <p className="rounded-lg border border-border p-6 text-sm text-muted-foreground">
                {intl.formatMessage({
                  id: "appwrite.mcpServers.empty",
                  defaultMessage: "No MCP servers are registered in this organization’s ContextForge catalog.",
                })}
              </p>
            </section>
          )}
          {servers.length > 0 ? (''')

for page, kind, permission, add_card in (
    ("Tools", "tools", "canCreateTool", "<AddToolsCard"),
    ("Resources", "resources", "canCreateResource", "<AddResourcesCard"),
    ("Prompts", "prompts", "canCreatePrompt", "<AddPromptsCard"),
):
    filename = f"src/pages/{page}.tsx"
    path = root / filename
    source = path.read_text()
    position = source.index("{" + permission + " &&", source.index("return (", source.index("const " + permission)))
    if add_card not in source[position:position + 160]:
        raise SystemExit(f"Review upstream changes in {filename}: expected the add card")
    newline = source.rfind("\n", 0, position) + 1
    indent = source[newline:position]
    empty = f'''{{!error && groups.length === 0 && !{permission} && (
  <p className="col-span-full rounded-lg border border-border p-6 text-sm text-muted-foreground">
    {{intl.formatMessage({{
      id: "appwrite.{kind}.empty",
      defaultMessage: "No {kind} are registered in this organization’s ContextForge catalog.",
    }})}}
  </p>
)}}'''
    path.write_text(source[:newline] + "".join(indent + line + "\n" for line in empty.splitlines()) + source[newline:])

replace("src/components/layout/Sidebar.tsx",
        'import { useIntl } from "react-intl";',
        'import { useIntl } from "react-intl";\nimport { useAuth } from "@/auth/useAuth";')
replace("src/components/layout/Sidebar.tsx",
        '  { labelKey: "navigation.prompts", path: "/app/prompts", icon: MessageSquareCode },',
        '  { labelKey: "navigation.prompts", path: "/app/prompts", icon: MessageSquareCode },\n'
        '  { labelKey: "navigation.plugins", path: "/app/plugins", icon: Blocks },')
replace("src/components/layout/Sidebar.tsx", '  const intl = useIntl();',
        '  const intl = useIntl();\n  const { hasPermission, permissionsLoading } = useAuth();')
replace("src/components/layout/Sidebar.tsx", '      .filter((item) => !item.hidden)',
        '      .filter((item) => !item.hidden && (item.path !== "/app/plugins" || '
        '(!permissionsLoading && hasPermission("plugins.read"))))')

plugin_component = "src/components/plugins/OrganizationPluginBindings.tsx"
shutil.copyfile(Path(__file__).with_name("overlay") / plugin_component, root / plugin_component)
replace("src/pages/Plugins.tsx", 'import { useIntl } from "react-intl";',
        'import { useIntl } from "react-intl";\n'
        'import { OrganizationPluginBindings } from "@/components/plugins/OrganizationPluginBindings";\n'
        'import { useAuth } from "@/auth/useAuth";')
replace("src/pages/Plugins.tsx", 'export function Plugins() {',
        'export function Plugins() {\n  const { hasPermission } = useAuth();')
replace("src/pages/Plugins.tsx", '    <PluginsPageLayout>\n      <PluginToolbar',
        '    <PluginsPageLayout>\n      {hasPermission("tools.manage_plugins") && <OrganizationPluginBindings plugins={allPlugins} />}\n'
        '      <PluginToolbar')
replace("src/pages/Plugins.tsx", '      <PluginsPageLayout>\n        <div role="status"',
        '      <PluginsPageLayout>\n'
        '        {hasPermission("tools.manage_plugins") && <OrganizationPluginBindings plugins={allPlugins} />}\n'
        '        <div role="status"')

for component in (
    "src/pages/Audit.tsx",
    "src/components/audit/ConversationList.tsx",
    "src/components/audit/TraceWaterfall.tsx",
):
    destination = root / component
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path(__file__).with_name("overlay") / component, destination)

replace("src/App.tsx", 'const Gateways = lazyNamed',
        'const Audit = lazyNamed(() => import("./pages/Audit"), "Audit");\nconst Gateways = lazyNamed')
replace("src/App.tsx", '  { path: "/app/gateways", component: Gateways },',
        '  { path: "/app/gateways", component: Gateways },\n  { path: "/app/audit", component: Audit },')
replace("src/components/layout/Sidebar.tsx", '  Blocks,', '  Activity,\n  Blocks,')
replace("src/components/layout/Sidebar.tsx",
        '  { labelKey: "navigation.virtualServers", path: "/app/gateways", icon: Server },',
        '  { labelKey: "navigation.virtualServers", path: "/app/gateways", icon: Server },\n'
        '  { labelKey: "navigation.audit", path: "/app/audit", icon: Activity },')
replace("src/components/layout/Sidebar.tsx", '(!permissionsLoading && hasPermission("plugins.read"))))',
        '(!permissionsLoading && hasPermission("plugins.read"))) && '
        '(item.path !== "/app/audit" || (!permissionsLoading && hasPermission("audit.read"))))')
for locale, label in (("en-US", "Audit"), ("es-ES", "Auditoría"), ("pt-BR", "Auditoria")):
    messages_path = root / f"src/i18n/locales/{locale}/navigation.json"
    messages = json.loads(messages_path.read_text())
    messages["navigation.audit"] = label
    messages_path.write_text(json.dumps(messages, indent=2, ensure_ascii=False) + "\n")

endpoint = root / "src/components/gateways/utils.ts"
source = endpoint.read_text()
start = source.index("// Prefers the gateway-supplied")
end = source.index("export function getTagDisplay", start)
endpoint.write_text(source[:start] + '''export function getVirtualServerEndpoint(server: Pick<VirtualServer, "id" | "url">) {
  const path = `/v1/contextforge/servers/${encodeURIComponent(server.id)}/mcp`;
  return typeof window === "undefined" ? path : window.location.origin + path;
}

''' + source[end:])

auth = root / "src/auth/AuthContext.tsx"
source = auth.read_text()
start = source.index("if (data.authenticated && data.user)")
end = source.index("} else {", start)
source = source[:start] + source[start:end].replace(
    "if (data.authenticated && data.user)", "if (data.authenticated && data.user && data.organizationTeamId)"
).replace("selectedTeamId: null,", "selectedTeamId: data.organizationTeamId,").replace(
    "user: data.user,", "user: { ...data.user, is_admin: false },"
) + source[end:]
auth.write_text(source)
replace("src/auth/AuthContext.tsx", "api\n      .get<SessionResponse>", "api\n      .get<SessionResponse & { organizationTeamId?: string }>")
print("Prepared the ContextForge organization UI.")
