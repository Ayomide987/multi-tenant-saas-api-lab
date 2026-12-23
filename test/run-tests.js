'use strict';
const http = require('node:http');
const assert = require('node:assert');
const { createApp } = require('../src/app');

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log(`ok - ${name}`); }
  catch (e) { failed++; console.log(`FAIL - ${name}: ${e.message}`); }
}

async function main() {
  // Tight free-plan request quota so quota enforcement is testable.
  const { handler, store } = createApp({ plans: { free: { projects: 3, apiKeys: 2, members: 3, requestsPerMinute: 25 } } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (method, path, { body, token, apiKey } = {}) => {
    const res = await fetch(base + path, { method,
      headers: { 'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(apiKey ? { 'X-API-Key': apiKey } : {}) },
      body: body && !['GET', 'HEAD'].includes(method) ? JSON.stringify(body) : undefined });
    let data = {}; try { data = await res.json(); } catch { /* empty */ }
    return { status: res.status, data, headers: res.headers };
  };
  const registerLogin = async (email) => {
    await call('POST', '/auth/register', { body: { email, password: 'Password123!', name: email } });
    const r = await call('POST', '/auth/login', { body: { email, password: 'Password123!' } });
    return r.data.token;
  };

  const alice = await registerLogin('alice@synthetic.example');   // owner of tenant A
  const bob = await registerLogin('bob@synthetic.example');       // owner of tenant B
  const carol = await registerLogin('carol@synthetic.example');   // invited member of A
  const dave = await registerLogin('dave@synthetic.example');     // viewer of A
  const eve = await registerLogin('eve@synthetic.example');       // outsider

  const orgA = (await call('POST', '/orgs', { token: alice, body: { name: 'Tenant A (synthetic)', plan: 'pro' } })).data;
  const orgB = (await call('POST', '/orgs', { token: bob, body: { name: 'Tenant B (synthetic)' } })).data;
  const projA = (await call('POST', `/orgs/${orgA.id}/projects`, { token: alice, body: { name: 'A secret project' } })).data;
  const keyA = (await call('POST', `/orgs/${orgA.id}/api-keys`, { token: alice, body: { name: 'A write key', scopes: ['read', 'write'] } })).data;

  // Invite carol (member) and dave (viewer) into A.
  const invCarol = (await call('POST', `/orgs/${orgA.id}/invites`, { token: alice, body: { email: 'carol@synthetic.example', role: 'member' } })).data;
  await call('POST', '/invites/accept', { token: carol, body: { token: invCarol.token } });
  const invDave = (await call('POST', `/orgs/${orgA.id}/invites`, { token: alice, body: { email: 'dave@synthetic.example', role: 'viewer' } })).data;
  await call('POST', '/invites/accept', { token: dave, body: { token: invDave.token } });

  await check('auth: wrong password and missing auth are rejected', async () => {
    assert.equal((await call('POST', '/auth/login', { body: { email: 'alice@synthetic.example', password: 'wrong-password' } })).status, 401);
    assert.equal((await call('GET', '/orgs')).status, 401);
    assert.equal((await call('GET', '/orgs', { apiKey: 'sk_pro_notarealkey000000' })).status, 401);
  });

  await check('isolation: outsider gets 404 on every tenant A path', async () => {
    const paths = [
      ['GET', `/orgs/${orgA.id}`], ['PATCH', `/orgs/${orgA.id}`],
      ['GET', `/orgs/${orgA.id}/members`], ['GET', `/orgs/${orgA.id}/projects`],
      ['POST', `/orgs/${orgA.id}/projects`], ['GET', `/orgs/${orgA.id}/projects/${projA.id}`],
      ['PATCH', `/orgs/${orgA.id}/projects/${projA.id}`], ['DELETE', `/orgs/${orgA.id}/projects/${projA.id}`],
      ['GET', `/orgs/${orgA.id}/api-keys`], ['POST', `/orgs/${orgA.id}/api-keys`],
      ['GET', `/orgs/${orgA.id}/invites`], ['POST', `/orgs/${orgA.id}/invites`],
      ['GET', `/orgs/${orgA.id}/audit-log`], ['POST', `/orgs/${orgA.id}/billing`],
    ];
    for (const [method, path] of paths) {
      const r = await call(method, path, { token: eve, body: { name: 'x', billingState: 'active' } });
      assert.equal(r.status, 404, `${method} ${path} -> ${r.status}`);
    }
  });

  await check('isolation: tenant B owner cannot reach tenant A (and vice versa)', async () => {
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects/${projA.id}`, { token: bob })).status, 404);
    assert.equal((await call('GET', `/orgs/${orgB.id}`, { token: alice })).status, 404);
    const mine = await call('GET', '/orgs', { token: bob });
    assert.deepEqual(mine.data.orgs.map((o) => o.id), [orgB.id]);
  });

  await check('isolation: member of A using B org id with A project id gets 404', async () => {
    assert.equal((await call('GET', `/orgs/${orgB.id}/projects/${projA.id}`, { token: carol })).status, 404);
    // Even the owner of A cannot fetch A's project under a wrong org id.
    assert.equal((await call('GET', `/orgs/${orgB.id}/projects/${projA.id}`, { token: alice })).status, 404);
  });

  await check('isolation: API key of tenant A cannot touch tenant B', async () => {
    assert.equal((await call('GET', `/orgs/${orgB.id}/projects`, { apiKey: keyA.secret })).status, 404);
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { apiKey: keyA.secret })).status, 200);
    const mine = await call('GET', '/orgs', { apiKey: keyA.secret });
    assert.deepEqual(mine.data.orgs.map((o) => o.id), [orgA.id]);
  });

  await check('role matrix: viewer reads but cannot write; member writes but cannot admin', async () => {
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { token: dave })).status, 200);
    assert.equal((await call('POST', `/orgs/${orgA.id}/projects`, { token: dave, body: { name: 'nope' } })).status, 403);
    assert.equal((await call('DELETE', `/orgs/${orgA.id}/projects/${projA.id}`, { token: carol })).status, 403);
    assert.equal((await call('GET', `/orgs/${orgA.id}/api-keys`, { token: carol })).status, 403);
    assert.equal((await call('GET', `/orgs/${orgA.id}/audit-log`, { token: carol })).status, 403);
    assert.equal((await call('POST', `/orgs/${orgA.id}/projects`, { token: carol, body: { name: 'Carol project' } })).status, 201);
  });

  await check('role matrix: owner cannot be demoted or removed; role change works', async () => {
    const members = (await call('GET', `/orgs/${orgA.id}/members`, { token: alice })).data.members;
    const aliceId = members.find((m) => m.role === 'owner').userId;
    const daveId = members.find((m) => m.email === 'dave@synthetic.example').userId;
    assert.equal((await call('PATCH', `/orgs/${orgA.id}/members/${aliceId}`, { token: alice, body: { role: 'viewer' } })).status, 403);
    assert.equal((await call('DELETE', `/orgs/${orgA.id}/members/${aliceId}`, { token: alice })).status, 403);
    assert.equal((await call('PATCH', `/orgs/${orgA.id}/members/${daveId}`, { token: alice, body: { role: 'member' } })).status, 200);
    assert.equal((await call('PATCH', `/orgs/${orgA.id}/members/${daveId}`, { token: alice, body: { role: 'viewer' } })).status, 200);
  });

  await check('api keys: secret shown once, hashed at rest, scopes enforced', async () => {
    const stored = [...store.apiKeys.values()].find((k) => k.id === keyA.id);
    assert.ok(stored.keyHash && stored.keyHash !== keyA.secret && !JSON.stringify(stored).includes(keyA.secret));
    const listed = (await call('GET', `/orgs/${orgA.id}/api-keys`, { token: alice })).data.apiKeys;
    assert.ok(!JSON.stringify(listed).includes(keyA.secret));
    const readKey = (await call('POST', `/orgs/${orgA.id}/api-keys`, { token: alice, body: { name: 'read only', scopes: ['read'] } })).data;
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { apiKey: readKey.secret })).status, 200);
    assert.equal((await call('POST', `/orgs/${orgA.id}/projects`, { apiKey: readKey.secret, body: { name: 'nope' } })).status, 403);
    assert.equal((await call('POST', `/orgs/${orgA.id}/projects`, { apiKey: keyA.secret, body: { name: 'via key' } })).status, 201);
  });

  await check('api keys: rotation revokes old secret immediately; revocation works', async () => {
    const rotated = (await call('POST', `/orgs/${orgA.id}/api-keys/${keyA.id}/rotate`, { token: alice })).data;
    assert.ok(rotated.secret && rotated.secret !== keyA.secret);
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { apiKey: keyA.secret })).status, 401);
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { apiKey: rotated.secret })).status, 200);
    await call('DELETE', `/orgs/${orgA.id}/api-keys/${rotated.id}`, { token: alice });
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { apiKey: rotated.secret })).status, 401);
  });

  await check('invites: email mismatch, reuse, revocation and expiry all fail', async () => {
    const inv = (await call('POST', `/orgs/${orgA.id}/invites`, { token: alice, body: { email: 'eve@synthetic.example', role: 'member' } })).data;
    assert.equal((await call('POST', '/invites/accept', { token: bob, body: { token: inv.token } })).status, 403);
    await call('DELETE', `/orgs/${orgA.id}/invites/${inv.id}`, { token: alice });
    assert.equal((await call('POST', '/invites/accept', { token: eve, body: { token: inv.token } })).status, 404);
    assert.equal((await call('POST', '/invites/accept', { token: carol, body: { token: invCarol.token } })).status, 404); // reuse
    const inv2 = (await call('POST', `/orgs/${orgA.id}/invites`, { token: alice, body: { email: 'eve@synthetic.example', role: 'viewer' } })).data;
    store.invites.get(inv2.id).expiresAt = Date.now() - 1000; // force expiry
    assert.equal((await call('POST', '/invites/accept', { token: eve, body: { token: inv2.token } })).status, 404);
  });

  await check('quota: free plan project limit, then upgrade lifts it', async () => {
    for (let i = 0; i < 3; i++) {
      assert.equal((await call('POST', `/orgs/${orgB.id}/projects`, { token: bob, body: { name: `B${i}` } })).status, 201);
    }
    const over = await call('POST', `/orgs/${orgB.id}/projects`, { token: bob, body: { name: 'one too many' } });
    assert.equal(over.status, 429); assert.equal(over.data.error.code, 'quota_exceeded');
    await call('PATCH', `/orgs/${orgB.id}`, { token: bob, body: { plan: 'pro' } });
    assert.equal((await call('POST', `/orgs/${orgB.id}/projects`, { token: bob, body: { name: 'now allowed' } })).status, 201);
  });

  await check('quota: free plan API-key and member limits', async () => {
    const orgC = (await call('POST', '/orgs', { token: eve, body: { name: 'Tenant C (synthetic)' } })).data;
    assert.equal((await call('POST', `/orgs/${orgC.id}/api-keys`, { token: eve, body: { scopes: ['read'] } })).status, 201);
    assert.equal((await call('POST', `/orgs/${orgC.id}/api-keys`, { token: eve, body: { scopes: ['read'] } })).status, 201);
    assert.equal((await call('POST', `/orgs/${orgC.id}/api-keys`, { token: eve, body: { scopes: ['read'] } })).status, 429);
    // members: eve + 2 invitees = 3 (free limit); 4th accept must fail
    for (const who of ['bob@synthetic.example', 'carol@synthetic.example']) {
      const inv = (await call('POST', `/orgs/${orgC.id}/invites`, { token: eve, body: { email: who, role: 'viewer' } })).data;
      const tok = who.startsWith('bob') ? bob : carol;
      assert.equal((await call('POST', '/invites/accept', { token: tok, body: { token: inv.token } })).status, 200);
    }
    const inv4 = (await call('POST', `/orgs/${orgC.id}/invites`, { token: eve, body: { email: 'dave@synthetic.example', role: 'viewer' } })).data;
    assert.equal((await call('POST', '/invites/accept', { token: dave, body: { token: inv4.token } })).status, 429);
  });

  await check('quota: per-tenant request rate limit returns 429 with headers', async () => {
    const orgD = (await call('POST', '/orgs', { token: eve, body: { name: 'Tenant D (synthetic)' } })).data;
    let last;
    for (let i = 0; i < 30; i++) last = await call('GET', `/orgs/${orgD.id}`, { token: eve });
    assert.equal(last.status, 429);
    assert.equal(last.headers.get('x-quota-limit'), '25');
    // Another tenant is unaffected by D's exhausted quota.
    assert.equal((await call('GET', `/orgs/${orgA.id}`, { token: alice })).status, 200);
  });

  await check('billing gate: past_due is read-only, owner can restore', async () => {
    assert.equal((await call('POST', `/orgs/${orgA.id}/billing`, { token: carol, body: { billingState: 'past_due' } })).status, 403);
    assert.equal((await call('POST', `/orgs/${orgA.id}/billing`, { token: alice, body: { billingState: 'past_due' } })).status, 200);
    assert.equal((await call('GET', `/orgs/${orgA.id}/projects`, { token: alice })).status, 200); // reads still work
    const write = await call('POST', `/orgs/${orgA.id}/projects`, { token: alice, body: { name: 'blocked' } });
    assert.equal(write.status, 402); assert.equal(write.data.error.code, 'billing_past_due');
    assert.equal((await call('PATCH', `/orgs/${orgA.id}/projects/${projA.id}`, { token: alice, body: { name: 'blocked' } })).status, 402);
    assert.equal((await call('POST', `/orgs/${orgA.id}/api-keys`, { token: alice, body: { scopes: ['read'] } })).status, 402);
    assert.equal((await call('POST', `/orgs/${orgA.id}/billing`, { token: alice, body: { billingState: 'active' } })).status, 200);
    assert.equal((await call('POST', `/orgs/${orgA.id}/projects`, { token: alice, body: { name: 'works again' } })).status, 201);
  });

  await check('audit log: tenant-scoped, admin-only, records key events', async () => {
    const log = (await call('GET', `/orgs/${orgA.id}/audit-log`, { token: alice })).data.entries;
    const actions = log.map((e) => e.action);
    for (const expected of ['org.created', 'member.joined', 'api_key.created', 'api_key.rotated', 'billing.changed', 'project.created']) {
      assert.ok(actions.includes(expected), `missing ${expected}`);
    }
    assert.ok(log.every((e) => e.orgId === orgA.id));
  });

  await check('dashboard, health and OpenAPI are served', async () => {
    const health = await call('GET', '/health');
    assert.equal(health.data.ok, true); assert.equal(health.data.syntheticData, true);
    const doc = await (await fetch(base + '/openapi.json')).json();
    assert.equal(doc.openapi, '3.0.3'); assert.ok(doc.paths['/orgs/{orgId}/projects']);
    const html = await (await fetch(base + '/')).text();
    assert.ok(html.includes('Multi-Tenant SaaS API Lab'));
  });

  server.close();
  console.log(`\n${passed} passed, ${failed} failed, ${passed + failed} total`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
