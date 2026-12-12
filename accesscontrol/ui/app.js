'use strict';
let token = '', policy = null;
const $ = (id) => document.getElementById(id);
const permissions = ['inspect', 'logs', 'deploy', 'operate', 'console', 'files', 'admin'];
const message = (text) => { $('message').textContent = text; };
async function api(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } });
  if (!response.ok) throw new Error(await response.text());
  return response;
}
function checks(parent, values, changed) {
  for (const name of permissions) {
    const label = document.createElement('label'), input = document.createElement('input');
    input.type = 'checkbox'; input.checked = values.includes(name);
    input.onchange = () => changed(name, input.checked); label.append(input, document.createTextNode(name)); parent.append(label);
  }
}
function toggleValue(array, value, enabled) { const index = array.indexOf(value); if (enabled && index < 0) array.push(value); else if (!enabled && index >= 0) array.splice(index, 1); }
function field(parent, title, value, changed, type = 'text') {
  const label = document.createElement('label'), input = document.createElement('input');
  label.textContent = title; input.type = type;
  if (type === 'checkbox') { input.checked = value; label.className = 'check'; } else input.value = value;
  input.oninput = () => changed(type === 'checkbox' ? input.checked : type === 'number' ? Number(input.value) : input.value);
  label.append(input); parent.append(label); return input;
}
const list = (value) => value.split(',').map(v => v.trim()).filter(Boolean);
function removeButton(parent, action) { const button = document.createElement('button'); button.className = 'danger'; button.textContent = 'Remove'; button.onclick = action; parent.append(button); }
function renderGrants() {
  $('grants').replaceChildren();
  policy.grants.forEach((grant, index) => {
    const card = document.createElement('div'); card.className = 'card';
    field(card, 'Principal (user:12 or team:3)', grant.principal, value => grant.principal = value);
    const container = document.createElement('div'); container.className = 'permissions'; checks(container, grant.permissions, (name, enabled) => toggleValue(grant.permissions, name, enabled)); card.append(container);
    removeButton(card, () => { policy.grants.splice(index, 1); renderGrants(); }); $('grants').append(card);
  });
}
function renderEndpoints() {
  $('endpoints').replaceChildren();
  policy.endpoints.forEach((endpoint, index) => {
    const card = document.createElement('div'); card.className = 'card';
    const title = document.createElement('h2'); title.textContent = endpoint.id || 'New endpoint'; card.append(title);
    field(card, 'Enabled', endpoint.enabled, value => endpoint.enabled = value, 'checkbox');
    field(card, 'Endpoint ID', endpoint.id, value => endpoint.id = value);
    if (endpoint.container) {
      field(card, 'Compose project', endpoint.container.project, value => endpoint.container.project = value);
      field(card, 'Compose service', endpoint.container.service, value => endpoint.container.service = value);
      field(card, 'Container HTTP port', endpoint.container.port, value => endpoint.container.port = value, 'number');
    } else {
      field(card, 'Upstream origin (for example http://warehouse:8080)', endpoint.upstream, value => endpoint.upstream = value);
    }
    field(card, 'Principals (comma separated user:12, team:3; * allows any cloud-authenticated user)', endpoint.principals.join(', '), value => endpoint.principals = list(value));
    field(card, 'HTTP methods', endpoint.methods.join(', '), value => endpoint.methods = list(value).map(v => v.toUpperCase()));
    field(card, 'Allowed path prefixes (comma separated)', endpoint.allowPaths.join(', '), value => endpoint.allowPaths = list(value));
    field(card, 'Denied path prefixes (comma separated)', endpoint.denyPaths.join(', '), value => endpoint.denyPaths = list(value));
    field(card, 'Allowed source CIDRs (empty allows any source)', endpoint.cidrs.join(', '), value => endpoint.cidrs = list(value));
    field(card, 'Require HTTPS at cloud entry', endpoint.requireHTTPS, value => endpoint.requireHTTPS = value, 'checkbox');
    if (endpoint.binding) {
      const heading = document.createElement('h3'); heading.textContent = 'Approved external sign-in returns'; card.append(heading);
      endpoint.redirects ||= [];
      endpoint.redirects.forEach((rule, ruleIndex) => {
        const box = document.createElement('div'); box.className = 'card';
        field(box, 'Request method', rule.method, value => rule.method = value.toUpperCase());
        field(box, 'Application path (exact)', rule.path, value => rule.path = value);
        field(box, 'HTTPS return address (exact; no query or fragment)', rule.url, value => rule.url = value);
        removeButton(box, () => { endpoint.redirects.splice(ruleIndex, 1); renderEndpoints(); }); card.append(box);
      });
      const add = document.createElement('button'); add.type = 'button'; add.textContent = 'Add approved return address';
      add.onclick = () => { endpoint.redirects.push({method:'POST',path:'',url:''}); renderEndpoints(); }; card.append(add);
    }
    const row = document.createElement('div'); row.className = 'row';
    for (const [key, label] of [['ratePerMinute', 'Requests per minute (shared endpoint limit)'], ['maxBodyBytes', 'Maximum body bytes'], ['timeoutSeconds', 'Request timeout seconds']]) field(row, label, endpoint[key], value => endpoint[key] = value, 'number');
    card.append(row); removeButton(card, () => { policy.endpoints.splice(index, 1); renderEndpoints(); }); $('endpoints').append(card);
  });
}
function render() {
  policy.grants ||= []; policy.endpoints ||= []; policy.backgroundPermissions ||= [];
  $('remote').checked = policy.remoteEnabled; $('pause-background').checked = policy.pauseBackground; $('cloud-policy-edits').checked = policy.allowCloudPolicyEdits; $('management-principal').value = policy.managementPrincipal ?? ''; $('public-key').value = policy.cloudPublicKey;
  $('status').textContent = policy.remoteEnabled ? 'Remote access enabled' : 'Remote access blocked';
  $('revision').textContent = `Saved revision ${policy.revision}`;
  renderGrants(); renderEndpoints(); $('background').replaceChildren(); checks($('background'), policy.backgroundPermissions, (name, enabled) => toggleValue(policy.backgroundPermissions, name, enabled));
}
async function load() { policy = await (await api('/api/policy')).json(); render(); }
function run(action) { return async (event) => { if (event) event.preventDefault(); try { await action(); } catch (error) { message(error.message); } }; }
function clearDeviceEnrollment() {
  $('authenticator-secret').value = '';
  $('authenticator-enrollment').hidden = true;
}
$('device-authenticator-form').onsubmit = run(async () => {
  const credential = $('authenticator-recovery-token').value;
  $('authenticator-recovery-token').value = '';
  const label = encodeURIComponent($('authenticator-label').value.trim());
  const response = await fetch('/api/device-authenticator?label=' + label, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + credential }
  });
  if (!response.ok) throw new Error(await response.text());
  const enrollment = await response.json();
  $('authenticator-secret').value = enrollment.secret;
  $('authenticator-enrollment').hidden = false;
});
$('clear-authenticator-enrollment').onclick = clearDeviceEnrollment;
$('device-authenticator').ontoggle = () => {
  if (!$('device-authenticator').open) clearDeviceEnrollment();
};
let localSignInTimer;
$('start-sign-in').onclick = run(async () => {
  clearTimeout(localSignInTimer);
  const signIn = await (await api('/api/local-sign-in', {method: 'POST'})).json();
  $('local-sign-in-code').value = signIn.code;
  $('local-sign-in').hidden = false;
  $('start-sign-in').hidden = true;
  const poll = run(async () => {
    try {
      const result = await api('/api/local-sign-in/finish', {method: 'POST', body: JSON.stringify(signIn)});
      if (result.status === 202) {
        localSignInTimer = setTimeout(poll, 2000);
        return;
      }
      token = (await result.json()).token;
      await load();
      $('local-sign-in-code').value = '';
      $('local-sign-in').hidden = true;
      $('start-sign-in').hidden = false;
      $('login').hidden = true;
      $('settings').hidden = false;
      message('Signed in.');
    } catch (error) {
      $('local-sign-in').hidden = true;
      $('start-sign-in').hidden = false;
      throw error;
    }
  });
  localSignInTimer = setTimeout(poll, 1000);
});
$('copy-sign-in-code').onclick = run(async () => navigator.clipboard.writeText($('local-sign-in-code').value));
$('lock').onclick = () => { void api('/api/session', {method: 'DELETE'}).catch(() => {}); token = ''; policy = null; $('integration-code').textContent=''; $('lan-token').value=''; $('integration-list').replaceChildren(); $('lan-routes').replaceChildren(); $('settings').hidden = true; $('login').hidden = false; $('audit-content').textContent = ''; $('audit-rows').replaceChildren(); auditText = ''; $('public-key').value = ''; $('grants').replaceChildren(); $('endpoints').replaceChildren(); $('background').replaceChildren(); $('binding-requests').replaceChildren(); $('status').textContent = 'Locked'; message('Settings locked.'); };
$('remote').onchange = () => policy.remoteEnabled = $('remote').checked;
$('pause-background').onchange = () => policy.pauseBackground = $('pause-background').checked;
$('cloud-policy-edits').onchange = () => policy.allowCloudPolicyEdits = $('cloud-policy-edits').checked;
$('management-principal').oninput = () => policy.managementPrincipal = $('management-principal').value.trim();
$('public-key').oninput = () => policy.cloudPublicKey = $('public-key').value.trim();
$('add-grant').onclick = () => { policy.grants.push({principal: '', permissions: []}); renderGrants(); };
$('add-endpoint').onclick = () => { policy.endpoints.push({id: '', enabled: false, upstream: '', principals: [], methods: ['GET', 'HEAD'], allowPaths: ['/'], denyPaths: [], cidrs: [], requireHTTPS: true, ratePerMinute: 120, maxBodyBytes: 1048576, timeoutSeconds: 30}); renderEndpoints(); };
$('reload').onclick = run(async () => { await load(); message('Saved policy reloaded.'); });
$('save').onclick = run(async () => { const response = await api('/api/policy', {method: 'PUT', body: JSON.stringify(policy)}); policy = await response.json(); render(); message('Policy saved.'); });
let auditText = '';
$('refresh-audit').onclick = run(async () => { auditText = await (await api('/api/audit')).text(); const lines = auditText.split('\n').filter(Boolean).slice(-200); $('audit-content').textContent = lines.join('\n'); $('audit-rows').replaceChildren();
  for (const line of lines.slice().reverse()) {
    let entry; try { entry = JSON.parse(line); } catch { continue; }
    const row = document.createElement('tr');
    const geo = entry.geo || {};
    for (const value of [entry.time, entry.visitor || entry.actor, entry.clientIp || '—', [geo.city, geo.countryCode].filter(Boolean).join(', ') || 'Unknown', geo.source || '—', [entry.decision, entry.status].filter(Boolean).join(' · '), entry.target]) {
      const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
    }
    $('audit-rows').append(row);
  } message('Showing the latest 200 audit records.'); });
$('download-audit').onclick = run(async () => { const text = await (await api('/api/audit')).text(); const url = URL.createObjectURL(new Blob([text], {type:'application/x-ndjson'})); const link = document.createElement('a'); link.href = url; link.download = 'edge-audit.jsonl'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); });
document.querySelectorAll('[data-tab]').forEach(button => button.onclick = () => { document.querySelectorAll('[data-tab]').forEach(item => item.classList.toggle('selected', item === button)); for (const name of ['access', 'http', 'bindings', 'audit', 'integrations', 'lan']) $(name).hidden = name !== button.dataset.tab; });

async function loadBindings() {
  const bindings = await (await api('/api/bindings')).json();
  const parent = $('binding-requests'); parent.replaceChildren();
  if (!bindings.length) { parent.textContent = 'No domain requests.'; return; }
  for (const binding of bindings) {
    const card = document.createElement('div'); card.className = 'card';
    const title = document.createElement('h3'); title.textContent = `${binding.domain}${binding.basePath} · ${binding.status}`;
    const summary = document.createElement('p'); summary.textContent = `${binding.public ? 'Public internet access' : 'Appwrite organization sign-in required'} → ${binding.endpoint.container ? `${binding.endpoint.container.project}/${binding.endpoint.container.service}:${binding.endpoint.container.port}` : binding.endpoint.upstream}`;
    const project = document.createElement('p'); project.textContent = `Project: ${binding.project} · Workload: ${binding.workload}`;
    const rules = document.createElement('pre'); rules.textContent = JSON.stringify(binding.endpoint, null, 2);
    card.append(title, summary, project, rules);
    const button = document.createElement('button'); button.textContent = binding.status === 'approved' ? 'Revoke access' : 'Approve domain';
    button.onclick = run(async () => {
      await load();
      await api('/api/bindings', { method:'PUT', body:JSON.stringify({id:binding.id, approve:binding.status!=='approved', revision:policy.revision}) });
      await load(); await loadBindings(); message('Local domain decision saved and audited.');
    });
    card.append(button);
    const dismiss = document.createElement('button'); dismiss.className='secondary'; dismiss.textContent='Dismiss request';
    dismiss.onclick=run(async()=>{ await load(); await api('/api/bindings',{method:'DELETE',body:JSON.stringify({id:binding.id,approve:false,revision:policy.revision})}); await load(); await loadBindings(); });
    card.append(dismiss); parent.append(card);
  }
}
$('refresh-bindings').onclick = run(loadBindings);

async function pairings() {
  const rows=await(await api('/api/integrations')).json();const root=$('integration-list');root.replaceChildren();
  for(const item of rows){const row=document.createElement('div');row.className='card';const label=document.createElement('p');label.textContent=`${item.name} · ${item.project} · ${item.paired?'Paired':'Pending'} · Expires ${item.expires}`;row.append(label);const revoke=document.createElement('button');revoke.textContent='Revoke ERP pairing';revoke.onclick=run(async()=>{await api('/api/integrations',{method:'DELETE',body:JSON.stringify({id:item.id})});await pairings();message('ERP pairing revoked.');});row.append(revoke);root.append(row);}
}
$('integration-refresh').onclick=run(pairings);
$('integration-issue').onclick=run(async()=>{const r=await(await api('/api/integrations',{method:'POST',body:JSON.stringify({name:$('integration-name').value,project:$('integration-project').value,canApprove:$('integration-approve').checked})})).json();$('integration-code').textContent=`One-time code (expires in five minutes): ${r.code}`;setTimeout(()=>{$('integration-code').textContent='';},300000);await pairings();});
async function lanRoutes(){const routes=await(await api('/api/lan')).json();const root=$('lan-routes');root.replaceChildren();for(const route of routes){const row=document.createElement('div');row.className='card';const label=document.createElement('p');label.textContent=`${route.domain} · ${route.enabled?'Enabled':'Disabled'} · ${route.ready?'Certificate ready':'Waiting for certificate/approval'}${route.notAfter?' · Expires '+route.notAfter:''}`;row.append(label);const edit=document.createElement('button');edit.textContent='Configure';edit.onclick=()=>{$('lan-domain').value=route.domain;$('lan-binding').value=route.bindingId;$('lan-broker').value=route.brokerUrl;$('lan-enabled').checked=route.enabled;$('lan-token').value='';};row.append(edit);root.append(row);}}
$('lan-refresh').onclick=run(lanRoutes);
$('lan-save').onclick=run(async()=>{await api('/api/lan',{method:'POST',body:JSON.stringify({domain:$('lan-domain').value,bindingId:$('lan-binding').value,brokerUrl:$('lan-broker').value,brokerToken:$('lan-token').value,enabled:$('lan-enabled').checked})});$('lan-token').value='';await lanRoutes();message('Device LAN route saved; certificate sync runs independently of project containers.');});
