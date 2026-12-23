'use strict';
/**
 * Multi-Tenant SaaS API Lab — Ayomide Titus Alonge (lab project, synthetic data).
 * Zero dependencies: Node.js built-ins only.
 *
 * Tenancy model: shared store, every tenant-owned row carries orgId, and every
 * tenant route resolves membership BEFORE touching the resource. A caller who
 * is not a member of the org in the URL gets 404 — identical to "does not
 * exist" — so tenant existence and resource existence never leak across tenants.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROLE_RANK = { viewer: 1, member: 2, admin: 3, owner: 4 };
const SCOPES = ['read', 'write', 'admin'];
const SCOPE_ROLE = { read: 'viewer', write: 'member', admin: 'admin' };
const BILLING_STATES = ['active', 'past_due', 'cancelled'];
const DEFAULT_PLANS = {
  free: { projects: 3, apiKeys: 2, members: 3, requestsPerMinute: 60 },
  pro: { projects: 100, apiKeys: 10, members: 50, requestsPerMinute: 600 },
};

const id = (p) => `${p}_${crypto.randomBytes(9).toString('base64url')}`;
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const nowIso = () => new Date().toISOString();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

function createStore() {
  return {
    users: new Map(),        // id -> {id,email,passwordHash,name,createdAt}
    usersByEmail: new Map(), // email -> id
    sessions: new Map(),     // tokenHash -> {userId, expiresAt}
    orgs: new Map(),         // id -> {id,name,slug,plan,billingState,createdAt,usage:{windowStart,count,total}}
    memberships: [],         // {orgId,userId,role,createdAt}
    invites: new Map(),      // id -> {id,orgId,email,role,tokenHash,expiresAt,acceptedAt,revokedAt,createdBy}
    apiKeys: new Map(),      // id -> {id,orgId,name,prefix,keyHash,scopes,createdAt,lastUsedAt,revokedAt,rotatedFrom}
    projects: new Map(),     // id -> {id,orgId,name,description,status,createdBy,createdAt,updatedAt}
    audit: [],               // {id,orgId,actorType,actorId,action,resource,detail,at}
  };
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const plans = { ...DEFAULT_PLANS, ...(options.plans || {}) };
  const inviteTtlMs = options.inviteTtlMs ?? 7 * 24 * 3600 * 1000;
  const sessionTtlMs = options.sessionTtlMs ?? 24 * 3600 * 1000;

  function audit(orgId, principal, action, resource, detail) {
    store.audit.push({
      id: id('aud'), orgId,
      actorType: principal ? principal.type : 'system',
      actorId: principal ? principal.actorId : 'system',
      action, resource, detail: detail || null, at: nowIso(),
    });
  }
  const membershipOf = (orgId, userId) =>
    store.memberships.find((m) => m.orgId === orgId && m.userId === userId) || null;
  const membersOf = (orgId) => store.memberships.filter((m) => m.orgId === orgId);

  function publicOrg(org, role) {
    return { id: org.id, name: org.name, slug: org.slug, plan: org.plan,
      billingState: org.billingState, role: role || null, createdAt: org.createdAt,
      limits: plans[org.plan],
      usage: { projects: [...store.projects.values()].filter((p) => p.orgId === org.id).length,
        members: membersOf(org.id).length,
        apiKeys: [...store.apiKeys.values()].filter((k) => k.orgId === org.id && !k.revokedAt).length,
        requestsThisMinute: org.usage.count, requestsTotal: org.usage.total } };
  }
  const publicProject = (p) => ({ ...p });
  const publicKey = (k) => ({ id: k.id, orgId: k.orgId, name: k.name, prefix: k.prefix,
    scopes: k.scopes, createdAt: k.createdAt, lastUsedAt: k.lastUsedAt,
    revokedAt: k.revokedAt, rotatedFrom: k.rotatedFrom || null });

  function send(res, status, body, headers = {}) {
    const payload = JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    res.end(payload);
  }
  const fail = (res, status, code, message) => send(res, status, { error: { code, message } });
  const notFound = (res) => fail(res, 404, 'not_found', 'Not found.');

  function readBody(req) {
    return new Promise((resolve, reject) => {
      let data = '';
      req.on('data', (c) => { data += c; if (data.length > 1_000_000) req.destroy(); });
      req.on('end', () => {
        if (!data) return resolve({});
        try { resolve(JSON.parse(data)); } catch { reject(new Error('invalid_json')); }
      });
      req.on('error', reject);
    });
  }

  /** Resolve caller: session bearer token OR tenant API key. */
  function authenticate(req) {
    const apiKey = req.headers['x-api-key'];
    if (apiKey) {
      const keyHash = sha256(apiKey);
      for (const key of store.apiKeys.values()) {
        if (key.keyHash === keyHash && !key.revokedAt) {
          key.lastUsedAt = nowIso();
          const role = key.scopes.includes('admin') ? 'admin'
            : key.scopes.includes('write') ? 'member' : 'viewer';
          return { type: 'api_key', actorId: key.id, orgId: key.orgId, scopes: key.scopes, role };
        }
      }
      return null;
    }
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) {
      const session = store.sessions.get(sha256(auth.slice(7)));
      if (session && session.expiresAt > Date.now()) {
        const user = store.users.get(session.userId);
        if (user) return { type: 'user', actorId: user.id, user };
      }
    }
    return null;
  }

  /**
   * Tenant gate. Returns {org, role} or sends 404/403 and returns null.
   * Non-members (and API keys of another tenant) always see 404.
   */
  function requireTenant(req, res, principal, orgId, minRole) {
    const org = store.orgs.get(orgId);
    if (!org) { notFound(res); return null; }
    let role = null;
    if (principal.type === 'api_key') {
      if (principal.orgId !== orgId) { notFound(res); return null; }
      role = principal.role;
    } else {
      const m = membershipOf(orgId, principal.user.id);
      if (!m) { notFound(res); return null; }
      role = m.role;
    }
    if (ROLE_RANK[role] < ROLE_RANK[minRole]) {
      fail(res, 403, 'forbidden', `Requires ${minRole} role or above; you are ${role}.`);
      return null;
    }
    // Per-tenant request quota (fixed 60s window).
    const now = Date.now();
    if (now - org.usage.windowStart >= 60_000) { org.usage.windowStart = now; org.usage.count = 0; }
    org.usage.count += 1; org.usage.total += 1;
    const limit = plans[org.plan].requestsPerMinute;
    res.setHeader('X-Quota-Limit', String(limit));
    res.setHeader('X-Quota-Remaining', String(Math.max(0, limit - org.usage.count)));
    if (org.usage.count > limit) {
      fail(res, 429, 'quota_exceeded', `Plan ${org.plan} allows ${limit} requests/minute for this tenant.`);
      return null;
    }
    // Billing gate: past_due / cancelled tenants are read-only.
    const isMutation = !['GET', 'HEAD'].includes(req.method);
    const billingRoute = /\/billing$/.test(req.url.split('?')[0]);
    if (isMutation && !billingRoute && org.billingState !== 'active') {
      fail(res, 402, 'billing_past_due',
        `Tenant billing is ${org.billingState}; the workspace is read-only until billing is active.`);
      return null;
    }
    return { org, role };
  }

  function issueApiKey(org, name, scopes, rotatedFrom) {
    const secret = `sk_${org.plan}_${crypto.randomBytes(24).toString('base64url')}`;
    const key = { id: id('key'), orgId: org.id, name, prefix: secret.slice(0, 12),
      keyHash: sha256(secret), scopes, createdAt: nowIso(), lastUsedAt: null,
      revokedAt: null, rotatedFrom: rotatedFrom || null };
    store.apiKeys.set(key.id, key);
    return { key, secret };
  }

  async function handler(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const parts = url.pathname.split('/').filter(Boolean);
    try {
      // ---- static dashboard + docs ----
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
        const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'));
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(html);
      }
      if (req.method === 'GET' && url.pathname === '/openapi.json') {
        const doc = fs.readFileSync(path.join(__dirname, '..', 'openapi.json'));
        res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(doc);
      }
      if (req.method === 'GET' && url.pathname === '/health') {
        return send(res, 200, { ok: true, lab: true, syntheticData: true,
          tenants: store.orgs.size, users: store.users.size });
      }

      const body = ['POST', 'PATCH', 'PUT'].includes(req.method) ? await readBody(req) : {};

      // ---- auth ----
      if (req.method === 'POST' && url.pathname === '/auth/register') {
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 8) {
          return fail(res, 400, 'validation', 'Valid email and a password of 8+ characters are required.');
        }
        if (store.usersByEmail.has(email)) return fail(res, 409, 'email_taken', 'Email already registered.');
        const user = { id: id('usr'), email, name: String(body.name || email.split('@')[0]),
          passwordHash: hashPassword(password), createdAt: nowIso() };
        store.users.set(user.id, user); store.usersByEmail.set(email, user.id);
        return send(res, 201, { id: user.id, email: user.email, name: user.name });
      }
      if (req.method === 'POST' && url.pathname === '/auth/login') {
        const email = String(body.email || '').trim().toLowerCase();
        const user = store.users.get(store.usersByEmail.get(email));
        if (!user || !verifyPassword(String(body.password || ''), user.passwordHash)) {
          return fail(res, 401, 'invalid_credentials', 'Invalid email or password.');
        }
        const token = crypto.randomBytes(32).toString('base64url');
        store.sessions.set(sha256(token), { userId: user.id, expiresAt: Date.now() + sessionTtlMs });
        return send(res, 200, { token, user: { id: user.id, email: user.email, name: user.name } });
      }

      const principal = authenticate(req);
      if (!principal) return fail(res, 401, 'unauthenticated', 'Bearer session token or X-API-Key required.');

      // ---- organisations ----
      if (url.pathname === '/orgs' && req.method === 'POST') {
        if (principal.type !== 'user') return fail(res, 403, 'forbidden', 'API keys cannot create organisations.');
        const name = String(body.name || '').trim();
        if (!name) return fail(res, 400, 'validation', 'Organisation name is required.');
        const plan = body.plan === 'pro' ? 'pro' : 'free';
        const org = { id: id('org'), name, plan, billingState: 'active',
          slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '-' + crypto.randomBytes(3).toString('hex'),
          createdAt: nowIso(), usage: { windowStart: Date.now(), count: 0, total: 0 } };
        store.orgs.set(org.id, org);
        store.memberships.push({ orgId: org.id, userId: principal.user.id, role: 'owner', createdAt: nowIso() });
        audit(org.id, principal, 'org.created', org.id, name);
        return send(res, 201, publicOrg(org, 'owner'));
      }
      if (url.pathname === '/orgs' && req.method === 'GET') {
        if (principal.type === 'api_key') {
          const org = store.orgs.get(principal.orgId);
          return send(res, 200, { orgs: org ? [publicOrg(org, principal.role)] : [] });
        }
        const mine = store.memberships.filter((m) => m.userId === principal.user.id)
          .map((m) => publicOrg(store.orgs.get(m.orgId), m.role));
        return send(res, 200, { orgs: mine });
      }

      // ---- invite acceptance (token carries the tenant) ----
      if (req.method === 'POST' && url.pathname === '/invites/accept') {
        if (principal.type !== 'user') return fail(res, 403, 'forbidden', 'Sign in as a user to accept an invite.');
        const tokenHash = sha256(String(body.token || ''));
        const invite = [...store.invites.values()].find((i) => i.tokenHash === tokenHash);
        if (!invite || invite.revokedAt || invite.acceptedAt || invite.expiresAt <= Date.now()) {
          return fail(res, 404, 'invite_invalid', 'Invite is invalid, expired or already used.');
        }
        if (invite.email !== principal.user.email) {
          return fail(res, 403, 'invite_email_mismatch', 'This invite was issued to a different email address.');
        }
        const org = store.orgs.get(invite.orgId);
        if (membershipOf(org.id, principal.user.id)) {
          return fail(res, 409, 'already_member', 'You are already a member of this organisation.');
        }
        if (membersOf(org.id).length >= plans[org.plan].members) {
          return fail(res, 429, 'quota_exceeded', `Plan ${org.plan} allows ${plans[org.plan].members} members.`);
        }
        invite.acceptedAt = nowIso();
        store.memberships.push({ orgId: org.id, userId: principal.user.id, role: invite.role, createdAt: nowIso() });
        audit(org.id, principal, 'member.joined', principal.user.id, invite.role);
        return send(res, 200, publicOrg(org, invite.role));
      }

      // ---- tenant-scoped routes: /orgs/:orgId/... ----
      if (parts[0] === 'orgs' && parts[1]) {
        const orgId = parts[1];
        const rest = parts.slice(2);

        if (rest.length === 0 && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'viewer'); if (!ctx) return;
          return send(res, 200, publicOrg(ctx.org, ctx.role));
        }
        if (rest.length === 0 && req.method === 'PATCH') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          if (body.name) ctx.org.name = String(body.name).trim();
          if (body.plan && plans[body.plan]) ctx.org.plan = body.plan; // simulated upgrade/downgrade
          audit(orgId, principal, 'org.updated', orgId, JSON.stringify(body));
          return send(res, 200, publicOrg(ctx.org, ctx.role));
        }
        if (rest[0] === 'billing' && req.method === 'POST') {
          // Owner-only, and exempt from the read-only gate so billing can be fixed.
          const ctx = requireTenant(req, res, principal, orgId, 'owner'); if (!ctx) return;
          if (!BILLING_STATES.includes(body.billingState)) {
            return fail(res, 400, 'validation', `billingState must be one of ${BILLING_STATES.join(', ')}.`);
          }
          ctx.org.billingState = body.billingState; // simulated webhook from a payment provider
          audit(orgId, principal, 'billing.changed', orgId, body.billingState);
          return send(res, 200, publicOrg(ctx.org, ctx.role));
        }

        // members
        if (rest[0] === 'members' && rest.length === 1 && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'viewer'); if (!ctx) return;
          return send(res, 200, { members: membersOf(orgId).map((m) => {
            const u = store.users.get(m.userId);
            return { userId: m.userId, email: u ? u.email : null, name: u ? u.name : null, role: m.role, joinedAt: m.createdAt };
          }) });
        }
        if (rest[0] === 'members' && rest.length === 2 && req.method === 'PATCH') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const target = membershipOf(orgId, rest[1]);
          if (!target) return notFound(res);
          if (!ROLE_RANK[body.role] || body.role === 'owner') {
            return fail(res, 400, 'validation', 'Role must be admin, member or viewer (ownership transfer is out of scope).');
          }
          if (target.role === 'owner') return fail(res, 403, 'forbidden', 'The owner role cannot be changed here.');
          target.role = body.role;
          audit(orgId, principal, 'member.role_changed', target.userId, body.role);
          return send(res, 200, { userId: target.userId, role: target.role });
        }
        if (rest[0] === 'members' && rest.length === 2 && req.method === 'DELETE') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const target = membershipOf(orgId, rest[1]);
          if (!target) return notFound(res);
          if (target.role === 'owner') return fail(res, 403, 'forbidden', 'The owner cannot be removed.');
          store.memberships = store.memberships.filter((m) => m !== target);
          audit(orgId, principal, 'member.removed', target.userId, null);
          return send(res, 200, { removed: target.userId });
        }

        // invites
        if (rest[0] === 'invites' && rest.length === 1 && req.method === 'POST') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const email = String(body.email || '').trim().toLowerCase();
          const role = ROLE_RANK[body.role] && body.role !== 'owner' ? body.role : 'member';
          if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail(res, 400, 'validation', 'Valid invite email required.');
          const token = crypto.randomBytes(32).toString('base64url');
          const invite = { id: id('inv'), orgId, email, role, tokenHash: sha256(token),
            expiresAt: Date.now() + inviteTtlMs, acceptedAt: null, revokedAt: null,
            createdBy: principal.actorId, createdAt: nowIso() };
          store.invites.set(invite.id, invite);
          audit(orgId, principal, 'invite.created', invite.id, `${email} as ${role}`);
          return send(res, 201, { id: invite.id, email, role, token,
            expiresAt: new Date(invite.expiresAt).toISOString(),
            note: 'Token shown once; only its hash is stored. In production this is emailed, never returned.' });
        }
        if (rest[0] === 'invites' && rest.length === 1 && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          return send(res, 200, { invites: [...store.invites.values()].filter((i) => i.orgId === orgId)
            .map((i) => ({ id: i.id, email: i.email, role: i.role, acceptedAt: i.acceptedAt,
              revokedAt: i.revokedAt, expiresAt: new Date(i.expiresAt).toISOString() })) });
        }
        if (rest[0] === 'invites' && rest.length === 2 && req.method === 'DELETE') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const invite = store.invites.get(rest[1]);
          if (!invite || invite.orgId !== orgId) return notFound(res);
          invite.revokedAt = nowIso();
          audit(orgId, principal, 'invite.revoked', invite.id, null);
          return send(res, 200, { revoked: invite.id });
        }

        // API keys
        if (rest[0] === 'api-keys' && rest.length === 1 && req.method === 'POST') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const scopes = Array.isArray(body.scopes) ? body.scopes.filter((s) => SCOPES.includes(s)) : ['read'];
          if (!scopes.length) return fail(res, 400, 'validation', `scopes must include at least one of ${SCOPES.join(', ')}.`);
          const active = [...store.apiKeys.values()].filter((k) => k.orgId === orgId && !k.revokedAt).length;
          if (active >= plans[ctx.org.plan].apiKeys) {
            return fail(res, 429, 'quota_exceeded', `Plan ${ctx.org.plan} allows ${plans[ctx.org.plan].apiKeys} active API keys.`);
          }
          const { key, secret } = issueApiKey(ctx.org, String(body.name || 'Untitled key'), scopes);
          audit(orgId, principal, 'api_key.created', key.id, scopes.join(','));
          return send(res, 201, { ...publicKey(key), secret, note: 'Secret shown once; only its SHA-256 hash is stored.' });
        }
        if (rest[0] === 'api-keys' && rest.length === 1 && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          return send(res, 200, { apiKeys: [...store.apiKeys.values()]
            .filter((k) => k.orgId === orgId).map(publicKey) });
        }
        if (rest[0] === 'api-keys' && rest.length === 3 && rest[2] === 'rotate' && req.method === 'POST') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const old = store.apiKeys.get(rest[1]);
          if (!old || old.orgId !== orgId || old.revokedAt) return notFound(res);
          old.revokedAt = nowIso();
          const { key, secret } = issueApiKey(ctx.org, old.name, old.scopes, old.id);
          audit(orgId, principal, 'api_key.rotated', key.id, `from ${old.id}`);
          return send(res, 201, { ...publicKey(key), secret, note: 'Old key revoked immediately; secret shown once.' });
        }
        if (rest[0] === 'api-keys' && rest.length === 2 && req.method === 'DELETE') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          const key = store.apiKeys.get(rest[1]);
          if (!key || key.orgId !== orgId) return notFound(res);
          key.revokedAt = nowIso();
          audit(orgId, principal, 'api_key.revoked', key.id, null);
          return send(res, 200, { revoked: key.id });
        }

        // projects (the tenant-scoped resource)
        if (rest[0] === 'projects' && rest.length === 1 && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'viewer'); if (!ctx) return;
          return send(res, 200, { projects: [...store.projects.values()]
            .filter((p) => p.orgId === orgId).map(publicProject) });
        }
        if (rest[0] === 'projects' && rest.length === 1 && req.method === 'POST') {
          const ctx = requireTenant(req, res, principal, orgId, 'member'); if (!ctx) return;
          const name = String(body.name || '').trim();
          if (!name) return fail(res, 400, 'validation', 'Project name is required.');
          const count = [...store.projects.values()].filter((p) => p.orgId === orgId).length;
          if (count >= plans[ctx.org.plan].projects) {
            return fail(res, 429, 'quota_exceeded',
              `Plan ${ctx.org.plan} allows ${plans[ctx.org.plan].projects} projects; upgrade to pro for more.`);
          }
          const project = { id: id('prj'), orgId, name,
            description: String(body.description || ''), status: 'active',
            createdBy: principal.actorId, createdAt: nowIso(), updatedAt: nowIso() };
          store.projects.set(project.id, project);
          audit(orgId, principal, 'project.created', project.id, name);
          return send(res, 201, publicProject(project));
        }
        if (rest[0] === 'projects' && rest.length === 2) {
          const minRole = req.method === 'GET' ? 'viewer' : req.method === 'DELETE' ? 'admin' : 'member';
          const ctx = requireTenant(req, res, principal, orgId, minRole); if (!ctx) return;
          const project = store.projects.get(rest[1]);
          // Cross-tenant resource ids are indistinguishable from missing ones.
          if (!project || project.orgId !== orgId) return notFound(res);
          if (req.method === 'GET') return send(res, 200, publicProject(project));
          if (req.method === 'PATCH') {
            if (body.name) project.name = String(body.name).trim();
            if (body.description !== undefined) project.description = String(body.description);
            if (body.status) project.status = String(body.status);
            project.updatedAt = nowIso();
            audit(orgId, principal, 'project.updated', project.id, null);
            return send(res, 200, publicProject(project));
          }
          if (req.method === 'DELETE') {
            store.projects.delete(project.id);
            audit(orgId, principal, 'project.deleted', project.id, project.name);
            return send(res, 200, { deleted: project.id });
          }
        }

        // audit log
        if (rest[0] === 'audit-log' && req.method === 'GET') {
          const ctx = requireTenant(req, res, principal, orgId, 'admin'); if (!ctx) return;
          return send(res, 200, { entries: store.audit.filter((a) => a.orgId === orgId).slice(-200) });
        }
      }
      return notFound(res);
    } catch (err) {
      if (err.message === 'invalid_json') return fail(res, 400, 'invalid_json', 'Request body must be valid JSON.');
      return fail(res, 500, 'internal', 'Internal error.');
    }
  }

  return { handler, store, plans };
}

module.exports = { createApp, createStore, DEFAULT_PLANS, ROLE_RANK };
