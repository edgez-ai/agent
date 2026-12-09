import assert from 'node:assert/strict';
import http from 'node:http';
import {execFileSync} from 'node:child_process';
import {chromium} from '@playwright/test';

// Disposable CI-only credentials, captured in process memory, never logged.
const credential=JSON.parse(execFileSync('docker',['exec','ui-gateway','python3','-c',
 'import json,pathlib;v=json.loads(pathlib.Path("/data/secrets.json").read_text());print(json.dumps({"email":"admin@example.com","password":v["PLATFORM_ADMIN_PASSWORD"]}))'],{encoding:'utf8'}));
const origin='http://127.0.0.1:8089';
const prefix='/contextforge';
const proxy=http.createServer((req,res)=>{
 if(!req.url.startsWith(prefix+'/')){res.writeHead(404);res.end();return;}
 const upstream=http.request('http://127.0.0.1:3000'+req.url.slice(prefix.length),{method:req.method,headers:req.headers},reply=>{
  const headers={...reply.headers};
  if(headers['set-cookie'])headers['set-cookie']=headers['set-cookie'].map(v=>v.replace(/Path=\//i,'Path='+prefix+'/'));
  if(headers.location?.startsWith('/'))headers.location=prefix+headers.location;
  res.writeHead(reply.statusCode,headers);reply.pipe(res);
 });
 upstream.on('error',()=>{res.writeHead(502);res.end();});req.pipe(upstream);
});
await new Promise(resolve=>proxy.listen(8089,'127.0.0.1',resolve));
const browser=await chromium.launch({headless:true});
try {
 const context=await browser.newContext();
 const page=await context.newPage();
 const escaped=[],errors=[];
 page.on('request',req=>{const u=new URL(req.url());if(u.origin===origin&&!u.pathname.startsWith(prefix+'/'))escaped.push(u.pathname);});
 page.on('pageerror',()=>errors.push('browser script error'));
 await page.goto(origin+prefix+'/app/');
 await page.getByLabel('Email Address',{exact:true}).fill(credential.email);
 await page.getByLabel('Password',{exact:true}).fill(credential.password);
 await page.getByRole('button',{name:'Sign In',exact:true}).click();
 await page.waitForURL(origin+prefix+'/app/',{timeout:30000});
 await page.getByRole('button',{name:'Tools',exact:true}).first().click();
 await page.waitForURL(origin+prefix+'/app/tools');
 await page.reload();
 await page.getByRole('button',{name:'Tools',exact:true}).first().waitFor();
 assert.equal(new URL(page.url()).pathname,prefix+'/app/tools');
 assert.deepEqual(escaped,[],'SPA navigation/assets/API requests must stay in the application prefix');
 assert.deepEqual(errors,[],'SPA scripts must execute without runtime errors');
 // Real protected audit API and real seeded rollups, never a mocked response.
 await page.getByRole('button',{name:'Virtual Servers',exact:true}).click();
 await page.waitForURL(origin+prefix+'/app/gateways');
 await page.getByRole('button',{name:'Actions for Audit acceptance A',exact:true}).click();
 await page.getByRole('menuitem',{name:'View details',exact:true}).click();
 await page.getByRole('tab',{name:'Audit and statistics',exact:true}).click();
 await page.getByRole('heading',{name:'Audit and statistics',exact:true}).waitFor();
 await page.getByText('76.9%',{exact:true}).waitFor();
 await page.getByRole('cell',{name:'service@ci.invalid',exact:true}).first().waitFor();
 assert.ok(!(await page.locator('body').textContent()).includes('SENSITIVE-MARKER'));
 assert.equal((await page.getByRole('table').textContent()).includes('foreign@ci.invalid'),false);
 const changed=page.waitForResponse(r=>r.url().includes('/audit-statistics?days=1&'));
 await page.getByRole('combobox',{name:'Audit period'}).selectOption('1');
 assert.equal((await changed).status(),200);
 await page.getByText('76.9%',{exact:true}).waitFor();
 assert.deepEqual(escaped,[],'Audit UI API and navigation stay inside the ERP prefix');
 assert.deepEqual(errors,[],'Audit panel must not introduce browser runtime errors');
 // Dedicated first-level Audit page: real captured MCP chain and stable deep link.
 await page.getByRole('button',{name:'Audit',exact:true}).click();
 await page.waitForURL(origin+prefix+'/app/audit');
 await page.getByRole('combobox',{name:'Audit virtual server'}).selectOption({label:'Trace acceptance A'});
 await page.getByRole('textbox',{name:'Trace ID or tool'}).fill('trace');
 const searched=page.waitForResponse(r=>r.url().includes('/transactions?')&&new URL(r.url()).searchParams.get('q')==='trace');
 await page.getByRole('region',{name:'MCP transaction list'}).getByRole('button',{name:'Search',exact:true}).click();
 const searchResponse=await searched;assert.equal(searchResponse.status(),200);
 assert.ok((await searchResponse.json()).transactions.length>0,'Synthetic trace tool must match the metadata search');
 const openTrace=page.getByRole('button',{name:/^Open trace /}).first();
 await openTrace.waitFor();await openTrace.click();
 await page.getByRole('heading',{name:'Request chain',exact:true}).waitFor();
 await page.getByRole('button',{name:'Inspect span http.request',exact:true}).waitFor();
 await page.getByRole('button',{name:'Inspect span upstream.request',exact:true}).click();
 await page.getByRole('complementary',{name:'Span details'}).getByText('ERP / REST upstream',{exact:true}).waitFor();
 await page.getByText(/User ID: [a-f0-9-]+/).waitFor();
 assert.ok(new URL(page.url()).searchParams.get('trace'));
 await page.reload();
 await page.getByRole('button',{name:'Inspect span upstream.request',exact:true}).waitFor();
 assert.ok(!(await page.locator('body').textContent()).includes('SENSITIVE-MARKER'));
 assert.deepEqual(escaped,[],'Audit chain deep links and resources stay inside prefix');
 assert.deepEqual(errors,[],'Trace viewer has no browser runtime errors');
 // Conversation grouping is a view over separate request traces.
 await page.getByRole('button',{name:'Conversations',exact:true}).click();
 await page.getByRole('heading',{name:'Conversations',exact:true}).waitFor();
 const groupRow=page.getByRole('row').filter({has:page.getByRole('cell',{name:'subject-ci-a',exact:true})});
 await groupRow.getByRole('button',{name:'Open conversation conversation-ci-a',exact:true}).click();
 await page.getByRole('complementary',{name:'Conversation metadata'}).getByText('conversation-ci-a',{exact:true}).waitFor();
 await page.getByRole('complementary',{name:'Conversation metadata'}).getByText('subject-ci-a',{exact:true}).waitFor();
 assert.ok(new URL(page.url()).searchParams.get('conversation'));
 assert.equal(await page.getByRole('button',{name:/^Open trace /}).count(),2);
 await page.getByRole('button',{name:/^Open trace /}).first().click();
 await page.getByRole('button',{name:'Inspect span upstream.request',exact:true}).waitFor();
 await page.reload();
 await page.getByRole('complementary',{name:'Conversation metadata'}).getByText('conversation-ci-a',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Back to transactions',exact:true}).click();
 assert.ok(new URL(page.url()).searchParams.get('conversation'));
 await page.getByRole('button',{name:/^Open trace /}).first().waitFor();
 assert.deepEqual(escaped,[],'Conversation links and API stay inside prefix');
 assert.deepEqual(errors,[],'Conversation view has no script errors');
 // Reviewed plugin configuration uses the real protected API and BFF CSRF flow.
 await page.getByRole('button',{name:'Plugins',exact:true}).click();
 await page.getByRole('button',{name:'View EdgeZFinancePolicy',exact:true}).click();
 const config=page.getByRole('region',{name:'Finance policy configuration',exact:true});
 await config.getByText('Active revision: 2',{exact:true}).waitFor();
 await config.getByLabel('Additional model instructions',{exact:false}).fill('Allow ordinary redacted finance analysis.');
 await config.getByRole('button',{name:'Save policy',exact:true}).click();
 await config.getByText(/Saved revision 3/).waitFor();
 await page.reload();
 await page.getByRole('button',{name:'View EdgeZFinancePolicy',exact:true}).click();
 await config.getByText('Active revision: 3',{exact:true}).waitFor();
 assert.equal(await config.getByLabel('Additional model instructions',{exact:false}).inputValue(),'Allow ordinary redacted finance analysis.');
 await config.getByRole('button',{name:'Use defaults',exact:true}).click();
 await config.getByRole('button',{name:'Save policy',exact:true}).click();
 await config.getByText(/Saved revision 4/).waitFor();
 assert.deepEqual(errors,[],'Policy configuration must not introduce browser script errors');
 // Session and CSRF stay the upstream implementation; the API JWT stays server-side.
 const session=await context.request.get(origin+prefix+'/auth/session');
 assert.equal(session.status(),200);
 const dto=await session.json();assert.ok(dto.user&&dto.csrfToken&&!dto.access_token);
 const rejected=await context.request.post(origin+prefix+'/api/tools',{data:{name:'not-created'}});
 assert.equal(rejected.status(),403,'Mutations without the BFF CSRF token must be denied');
 await context.close();
 // Same image, production cookie configuration, physically internal HTTP.
 const secure=await fetch('http://127.0.0.1:3001/auth/login',{method:'POST',headers:{'Content-Type':'application/json','Origin':'https://ci.example.invalid'},body:JSON.stringify(credential)});
 assert.equal(secure.status,200);
 for(const name of ['bff_sid','bff_csrf']){
  const cookie=secure.headers.getSetCookie().find(c=>c.startsWith(name+'='));
  assert.ok(cookie?.includes('Secure')&&cookie.includes('HttpOnly'),'Production BFF cookies must be Secure and HttpOnly');
 }
 const secureBody=await secure.json();assert.ok(!secureBody.access_token,'Never return an API JWT to the browser');
 console.log('New React UI login, prefixed routing/deep reload/assets/API, opaque session, CSRF rejection and production cookies passed');
} finally {await browser.close();await new Promise(resolve=>proxy.close(resolve));}
