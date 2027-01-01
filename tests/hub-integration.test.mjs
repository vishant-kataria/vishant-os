import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import hubAdminEntry from '../api/hub-admin-entry.mjs';
import { hubAdmin } from '../server/hub-admin.mjs';
import {
  getOsHubPublicOrigin,
  isOsHubTrustEnabled,
  verifyOsHubLogoutRequest,
} from '../server/hub-auth.mjs';

function makeRes() {
  const headers = {};
  return {
    statusCode: 0,
    headers,
    body: '',
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    end(chunk) { this.body = chunk === undefined ? '' : Buffer.isBuffer(chunk) ? chunk : String(chunk); },
  };
}

test('OS Hub integration defaults trust off, rejects browser Origin, and preserves native /admin fallback', async () => {
  assert.equal(isOsHubTrustEnabled({}), false);
  assert.equal(isOsHubTrustEnabled({ OS_HUB_TRUST_ENABLED: 'false' }), false);
  assert.equal(isOsHubTrustEnabled({ OS_HUB_TRUST_ENABLED: 'true' }), true);
  assert.equal(getOsHubPublicOrigin({ OS_HUB_ORIGIN: 'https://login.vishant.me' }), null);
  assert.equal(getOsHubPublicOrigin({ OS_HUB_ORIGIN: 'http://admin.vishant.me' }), null);
  assert.equal(getOsHubPublicOrigin({ OS_HUB_ORIGIN: 'https://admin.vishant.me' }), 'https://admin.vishant.me');

  // Internal hub endpoint fails closed when trust is off
  const disabledRes = makeRes();
  await hubAdmin(
    { method: 'GET', headers: {}, query: {} },
    disabledRes,
    'apps',
    { env: { OS_HUB_TRUST_ENABLED: 'false' }, sql: async () => [] },
  );
  assert.equal(disabledRes.statusCode, 503);
  assert.equal(JSON.parse(disabledRes.body).code, 'OS_HUB_DISABLED');

  // Internal hub endpoint rejects browser Origin header
  const originRes = makeRes();
  await hubAdmin(
    { method: 'GET', headers: { origin: 'https://admin.vishant.me' }, query: {} },
    originRes,
    'apps',
    { env: { OS_HUB_TRUST_ENABLED: 'true' }, sql: async () => [] },
  );
  assert.equal(originRes.statusCode, 403);
  assert.equal(JSON.parse(originRes.body).code, 'ORIGIN_REJECTED');

  // /admin entry serves native admin/index.html when trust is off
  const nativeRes = makeRes();
  hubAdminEntry(
    { method: 'GET', query: {}, headers: {} },
    nativeRes,
    { env: { OS_HUB_TRUST_ENABLED: 'false', OS_HUB_ORIGIN: 'https://admin.vishant.me' } },
  );
  assert.equal(nativeRes.statusCode, 200);
  assert.match(nativeRes.body, /owner\.exe/);
  assert.match(nativeRes.headers['content-security-policy'], /https:\/\/assets\.vishant\.me\/projects\//);

  // /admin entry redirects 302 to fixed Hub target when trust is on
  const redirectRes = makeRes();
  hubAdminEntry(
    { method: 'GET', query: {}, headers: {} },
    redirectRes,
    { env: { OS_HUB_TRUST_ENABLED: 'true', OS_HUB_ORIGIN: 'https://admin.vishant.me' } },
  );
  assert.equal(redirectRes.statusCode, 302);
  assert.equal(redirectRes.headers.location, 'https://admin.vishant.me/login?target=os');

  // /admin?native=1 preserves rollback even when trust is on
  const rollbackRes = makeRes();
  hubAdminEntry(
    { method: 'GET', query: { native: '1' }, headers: {} },
    rollbackRes,
    { env: { OS_HUB_TRUST_ENABLED: 'true', OS_HUB_ORIGIN: 'https://admin.vishant.me' } },
  );
  assert.equal(rollbackRes.statusCode, 200);
  assert.match(rollbackRes.body, /owner\.exe/);

  // Back-channel logout HMAC verification
  const secret = 'os-test-internal-secret-at-least-32-chars!!';
  const ts = String(Math.floor(Date.now() / 1000));
  const rawBody = JSON.stringify({
    ownerId: '11111111-1111-4111-8111-111111111111',
    sessionId: '22222222-2222-4222-8222-222222222222',
    sessionEpoch: 2,
    all: false,
  });
  const sig = crypto.createHmac('sha256', secret).update(`${ts}:${rawBody}`).digest('hex');
  const parsedLogout = verifyOsHubLogoutRequest(
    { headers: { 'x-os-ts': ts, 'x-os-sig': sig } },
    rawBody,
    { env: { OS_HUB_INTERNAL_SECRET: secret } },
  );
  assert.equal(parsedLogout.sessionId, '22222222-2222-4222-8222-222222222222');
  assert.equal(parsedLogout.all, false);
});

test('vercel.json route order, function bundling, and SQL role grants preserve SSR, /link-tree, and Hub internal routes', () => {
  const vercel = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'vercel.json'), 'utf8'));
  assert.equal(vercel.functions['api/hub-admin-entry.mjs']?.includeFiles, 'admin/index.html');
  assert.ok(vercel.functions['api/pages/render.mjs']?.includeFiles?.includes('index.html'));

  const rewrites = vercel.rewrites;
  const idx = (src) => rewrites.findIndex((r) => r.source === src);

  // Public SSR and /link-tree preserved
  assert.notEqual(idx('/'), -1);
  assert.notEqual(idx('/portfolio'), -1);
  assert.notEqual(idx('/projects'), -1);
  assert.notEqual(idx('/link-tree'), -1);
  assert.notEqual(idx('/link-tree/:path*'), -1);

  // /admin and /admin/ and /admin/index.html routed to hub-admin-entry
  for (const adminSrc of ['/admin', '/admin/', '/admin/index.html']) {
    const r = rewrites.find((item) => item.source === adminSrc);
    assert.equal(r?.destination, '/api/hub-admin-entry');
  }

  // /projects/api/internal/hub/:action MUST precede /projects/api/:action
  const internalIdx = idx('/projects/api/internal/hub/:action');
  const nativeApiIdx = idx('/projects/api/:action');
  assert.notEqual(internalIdx, -1);
  assert.notEqual(nativeApiIdx, -1);
  assert.ok(internalIdx < nativeApiIdx, 'Internal Hub rewrite must precede /projects/api/:action');

  // Neon migration SQL grants site_projects_admin and revokes PUBLIC & site_projects_read
  const sql = fs.readFileSync(path.join(process.cwd(), 'server', 'permissions', 'hub-integration.sql'), 'utf8');
  assert.match(sql, /REVOKE ALL ON public\.hub_consumed_grants FROM PUBLIC/i);
  assert.match(sql, /REVOKE ALL ON public\.hub_consumed_grants FROM site_projects_read/i);
  assert.match(sql, /GRANT SELECT, INSERT, DELETE ON public\.hub_consumed_grants TO site_projects_admin/i);
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/i);
});
