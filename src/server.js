'use strict';
const http = require('node:http');
const { createApp } = require('./app');

const { handler, store } = createApp();
const port = Number(process.env.PORT || 4182);

// Synthetic demo seed (labelled demo data — never real tenants).
async function seed() {
  const base = `http://127.0.0.1:${port}`;
  const call = async (method, path, body, token) => {
    const res = await fetch(base + path, { method,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body ? JSON.stringify(body) : undefined });
    return res.json();
  };
  await call('POST', '/auth/register', { email: 'owner@demo.example', password: 'DemoPass123!', name: 'Demo Owner' });
  const { token } = await call('POST', '/auth/login', { email: 'owner@demo.example', password: 'DemoPass123!' });
  const org = await call('POST', '/orgs', { name: 'Demo Workspace (synthetic)', plan: 'pro' }, token);
  await call('POST', `/orgs/${org.id}/projects`, { name: 'Demo project', description: 'Synthetic seed data.' }, token);
  console.log(`Demo login: owner@demo.example / DemoPass123!  (synthetic)  org: ${org.id}`);
}

const server = http.createServer(handler);
server.listen(port, async () => {
  console.log(`Multi-tenant SaaS API lab: http://localhost:${port}  (dashboard + API, synthetic data)`);
  if (process.env.SEED_DEMO !== '0') { try { await seed(); } catch { /* seed is best-effort */ } }
});
module.exports = { server, store };
