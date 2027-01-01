import crypto from 'node:crypto';
import https from 'node:https';
import net from 'node:net';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_GRANT_TTL_SEC = 120;
const MAX_APPROVAL_TTL_SEC = 90;
const CLOCK_SKEW_SEC = 30;
const HMAC_WINDOW_SEC = 60;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const APPROVAL_TYP = 'vnd.vishant.approval+jwt';
const GRANT_TYP = 'vnd.vishant.grant+jwt';

let testOverrides = null;

// Programmatic test hook only (never driven by environment variables).
export function setOsHubAuthTestOverrides(overrides) {
  testOverrides = overrides || null;
}

export class OsHubAuthError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'OsHubAuthError';
    this.status = status;
    this.code = code;
  }
}

export function isOsHubTrustEnabled(env = process.env) {
  return String(env.OS_HUB_TRUST_ENABLED ?? '').trim().toLowerCase() === 'true';
}

export function getOsHubPublicOrigin(env = process.env) {
  const raw = String(env.OS_HUB_ORIGIN ?? '').trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'login.vishant.me') return null;
    if (LOOPBACK_HOSTS.has(host) && !testOverrides?.allowLoopbackHubOrigin) return null;
    if (!LOOPBACK_HOSTS.has(host) && !host.includes('.')) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function nowMs() {
  return testOverrides?.now ? testOverrides.now() : Date.now();
}

export function assertNoBrowserOrigin(req) {
  const origin = req.headers?.origin;
  if (typeof origin === 'string' && origin.trim() !== '') {
    throw new OsHubAuthError(403, 'ORIGIN_REJECTED', 'Browser cross-origin requests are forbidden on internal Hub endpoints.');
  }
}

export function canonicalJsonStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJsonStringify(item))).join(',') + ']';
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(value[k])}`).join(',') + '}';
}

export function stripApprovalMeta(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const clean = {};
  for (const [k, v] of Object.entries(body)) {
    if (k === 'reauth' || k === 'approvalToken' || v === undefined) continue;
    clean[k] = v;
  }
  return clean;
}

export function hashApprovalBody(body) {
  return crypto.createHash('sha256').update(canonicalJsonStringify(stripApprovalMeta(body)), 'utf8').digest('hex');
}

function decodeBase64UrlJson(part, errorCode) {
  if (typeof part !== 'string' || !/^[A-Za-z0-9_-]+$/.test(part)) {
    throw new OsHubAuthError(401, errorCode, 'Signed token is malformed.');
  }
  try {
    const parsed = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not object');
    }
    return parsed;
  } catch {
    throw new OsHubAuthError(401, errorCode, 'Signed token payload could not be parsed.');
  }
}

function loadTrustedPublicKeys(env = process.env) {
  const keys = new Map();
  const register = (kid, rawPem) => {
    const cleanKid = String(kid || '').trim();
    const pem = String(rawPem || '').replace(/\\n/g, '\n').trim();
    if (!cleanKid || !pem) return;
    try {
      const keyObj = crypto.createPublicKey(pem);
      if (keyObj.asymmetricKeyType === 'ed25519') {
        keys.set(cleanKid, keyObj);
      }
    } catch {
      // Ignore invalid PEM; fail closed if key map lacks kid
    }
  };

  const jsonRaw = String(env.OS_HUB_SIGNING_PUBLIC_KEYS_JSON ?? '').trim();
  if (jsonRaw) {
    try {
      const parsed = JSON.parse(jsonRaw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === 'string') register(k, v);
        }
      }
    } catch {
      throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'Hub signing public key ring is misconfigured.');
    }
  }

  const singleKid = String(env.OS_HUB_SIGNING_KEY_ID ?? '').trim();
  const singlePem = String(env.OS_HUB_SIGNING_PUBLIC_KEY_PEM ?? '').trim();
  if (singleKid && singlePem) {
    register(singleKid, singlePem);
  }
  return keys;
}

function getInternalSecret(env = process.env) {
  const secret = String(env.OS_HUB_INTERNAL_SECRET ?? '').trim();
  if (secret.length < 32) {
    throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'OS_HUB_INTERNAL_SECRET is not configured.');
  }
  return secret;
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

async function verifyLiveHubSession({
  hubOrigin,
  internalSecret,
  ownerId,
  sessionId,
  sessionEpoch,
  kid,
  approvalKid = null,
}) {
  const parsed = new URL(hubOrigin);
  const ts = String(Math.floor(nowMs() / 1000));
  const rawBody = JSON.stringify({
    ownerId,
    sessionId,
    sessionEpoch,
    kid,
    ...(approvalKid ? { approvalKid } : {}),
  });
  const sig = crypto
    .createHmac('sha256', internalSecret)
    .update(`${ts}:${rawBody}`, 'utf8')
    .digest('hex');

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : 443;
  const servername = testOverrides?.hubTlsServername || (net.isIP(host) === 0 ? host : undefined);
  const timeoutMs = testOverrides?.verifyTimeoutMs ?? 3500;

  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'Content-Length': String(Buffer.byteLength(rawBody, 'utf8')),
    'X-Os-Ts': ts,
    'X-Os-Sig': sig,
  };
  if (testOverrides?.hubHostHeader) {
    headers.Host = testOverrides.hubHostHeader;
  }

  let res;
  try {
    res = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: host,
          port,
          path: '/internal/os/session-verify',
          method: 'POST',
          headers,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          ca: testOverrides?.hubCaCert,
          servername,
        },
        (response) => {
          const chunks = [];
          let total = 0;
          response.on('data', (chunk) => {
            total += chunk.length;
            if (total > 16_384) {
              req.destroy(new Error('RESPONSE_TOO_LARGE'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => {
            resolve({
              statusCode: response.statusCode || 0,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );
      req.setTimeout(timeoutMs, () => req.destroy(new Error('TIMEOUT')));
      req.on('error', reject);
      req.write(rawBody);
      req.end();
    });
  } catch {
    throw new OsHubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Unable to verify Hub session over HTTPS.');
  }

  if (res.statusCode !== 200) {
    throw new OsHubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Hub live session verification failed.');
  }

  let parsedBody = null;
  try {
    parsedBody = JSON.parse(res.body);
  } catch {
    parsedBody = null;
  }
  if (!parsedBody || parsedBody.ok !== true || typeof parsedBody.active !== 'boolean') {
    throw new OsHubAuthError(503, 'HUB_VERIFY_UNAVAILABLE', 'Invalid Hub session verification response.');
  }
  return { active: parsedBody.active, reason: parsedBody.reason };
}

async function consumeJtiAtomically(sql, { jti, tokenType, action = null, sessionId, expSec }) {
  const nowIso = new Date(nowMs()).toISOString();
  const expIso = new Date(expSec * 1000).toISOString();
  let rows;
  try {
    rows = await sql(
      `INSERT INTO public.hub_consumed_grants (jti, token_type, action, session_id, consumed_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (jti) DO NOTHING
       RETURNING jti`,
      [jti, tokenType, action, sessionId, nowIso, expIso],
    );
  } catch {
    throw new OsHubAuthError(503, 'OS_DB_UNAVAILABLE', 'Could not persist single-use token consumption.');
  }
  return Array.isArray(rows) && rows.length > 0;
}

export async function verifyOsHubGrantRequest(req, sql, { requiredScope, consumeWrite = false, env = process.env }) {
  assertNoBrowserOrigin(req);

  if (!isOsHubTrustEnabled(env)) {
    throw new OsHubAuthError(503, 'OS_HUB_DISABLED', 'Vishant OS Hub trust is disabled.');
  }

  const hubOrigin = getOsHubPublicOrigin(env);
  if (!hubOrigin) {
    throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'OS_HUB_ORIGIN is missing or invalid.');
  }
  const internalSecret = getInternalSecret(env);
  const expectedIssuer = String(env.OS_HUB_ISSUER ?? '').trim() || new URL(hubOrigin).hostname;
  const keyRing = loadTrustedPublicKeys(env);
  if (keyRing.size === 0) {
    throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'No trusted Hub Ed25519 public keys configured.');
  }

  const authHeader = String(req.headers?.authorization || '');
  const match = /^Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(authHeader.trim());
  if (!match) {
    throw new OsHubAuthError(401, 'GRANT_MISSING', 'Missing or malformed Bearer service grant.');
  }

  const parts = match[1].split('.');
  const header = decodeBase64UrlJson(parts[0], 'GRANT_MALFORMED');
  const payload = decodeBase64UrlJson(parts[1], 'GRANT_MALFORMED');

  if (header.alg !== 'EdDSA' || header.typ !== GRANT_TYP || typeof header.kid !== 'string' || !header.kid.trim()) {
    throw new OsHubAuthError(401, 'GRANT_ALGORITHM_REJECTED', 'Invalid grant header or algorithm.');
  }

  const pubKey = keyRing.get(header.kid.trim());
  if (!pubKey) {
    throw new OsHubAuthError(401, 'GRANT_KEY_UNTRUSTED', 'Signing key ID is unknown or untrusted.');
  }

  let sigOk = false;
  try {
    sigOk = crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'), pubKey, Buffer.from(parts[2], 'base64url'));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    throw new OsHubAuthError(401, 'GRANT_SIGNATURE_INVALID', 'Service grant signature verification failed.');
  }

  if (payload.iss !== expectedIssuer) {
    throw new OsHubAuthError(403, 'GRANT_ISSUER_MISMATCH', 'Invalid grant issuer.');
  }
  if (payload.aud !== 'os') {
    throw new OsHubAuthError(403, 'GRANT_AUDIENCE_MISMATCH', 'Grant audience does not match Vishant OS.');
  }
  if (payload.scope !== requiredScope) {
    throw new OsHubAuthError(403, 'GRANT_SCOPE_MISMATCH', 'Grant scope is insufficient for this action.');
  }
  if (!UUID_RE.test(String(payload.sub || '')) || !UUID_RE.test(String(payload.sid || '')) || !UUID_RE.test(String(payload.jti || ''))) {
    throw new OsHubAuthError(401, 'GRANT_CLAIMS_INVALID', 'Grant subject, session, or token ID is invalid.');
  }
  if (!Number.isInteger(payload.epoch) || payload.epoch < 1) {
    throw new OsHubAuthError(401, 'GRANT_CLAIMS_INVALID', 'Grant session epoch is invalid.');
  }

  const nowSec = Math.floor(nowMs() / 1000);
  if (
    !Number.isInteger(payload.iat) ||
    !Number.isInteger(payload.exp) ||
    payload.exp <= payload.iat ||
    payload.exp - payload.iat > MAX_GRANT_TTL_SEC
  ) {
    throw new OsHubAuthError(401, 'GRANT_TTL_INVALID', 'Grant lifetime exceeds allowed bounds.');
  }
  if (payload.iat > nowSec + CLOCK_SKEW_SEC) {
    throw new OsHubAuthError(401, 'GRANT_CLOCK_SKEW', 'Grant issued-at exceeds allowed clock skew.');
  }
  if (nowSec >= payload.exp) {
    throw new OsHubAuthError(401, 'GRANT_EXPIRED', 'Service grant has expired.');
  }

  const live = await verifyLiveHubSession({
    hubOrigin,
    internalSecret,
    ownerId: payload.sub,
    sessionId: payload.sid,
    sessionEpoch: payload.epoch,
    kid: header.kid.trim(),
  });
  if (!live.active) {
    if (live.reason === 'os_hub_disabled') {
      throw new OsHubAuthError(503, 'OS_HUB_DISABLED', 'Vishant OS Hub integration is disabled.');
    }
    if (live.reason === 'key_revoked') {
      throw new OsHubAuthError(401, 'GRANT_KEY_UNTRUSTED', 'Hub signing key has been revoked.');
    }
    throw new OsHubAuthError(401, 'GRANT_SESSION_REVOKED', 'Linked Hub session or OS window is inactive.');
  }

  if (consumeWrite) {
    const consumed = await consumeJtiAtomically(sql, {
      jti: payload.jti,
      tokenType: 'grant',
      action: requiredScope,
      sessionId: payload.sid,
      expSec: payload.exp,
    });
    if (!consumed) {
      throw new OsHubAuthError(401, 'GRANT_REPLAYED', 'Write grant token ID has already been consumed.');
    }
  }

  return {
    ownerId: payload.sub,
    sessionId: payload.sid,
    sessionEpoch: payload.epoch,
    audience: 'os',
    scope: payload.scope,
    jti: payload.jti,
    kid: header.kid.trim(),
    iat: payload.iat,
    exp: payload.exp,
  };
}

export async function verifyOsCentralApprovalRequest(
  req,
  sql,
  {
    grant,
    expectedAction,
    expectedMethod,
    expectedTarget,
    expectedVersion = null,
    expectedBody,
    env = process.env,
  },
) {
  if (req.body && typeof req.body === 'object' && ('reauth' in req.body || 'password' in req.body || 'totpCode' in req.body)) {
    throw new OsHubAuthError(400, 'CREDENTIALS_FORBIDDEN', 'Credentials must never be sent downstream; supply a Hub central approval token.');
  }

  const rawToken = String(req.headers?.['x-hub-approval'] || '').trim();
  if (!rawToken) {
    throw new OsHubAuthError(403, 'APPROVAL_REQUIRED', 'Fresh central password and authenticator approval is required for this sensitive action.');
  }

  const hubOrigin = getOsHubPublicOrigin(env);
  if (!hubOrigin) {
    throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'OS_HUB_ORIGIN is missing or invalid.');
  }
  const internalSecret = getInternalSecret(env);
  const expectedIssuer = String(env.OS_HUB_ISSUER ?? '').trim() || new URL(hubOrigin).hostname;
  const keyRing = loadTrustedPublicKeys(env);
  if (keyRing.size === 0) {
    throw new OsHubAuthError(503, 'HUB_CONFIG_INVALID', 'No trusted Hub Ed25519 public keys configured.');
  }

  const parts = rawToken.split('.');
  if (parts.length !== 3) {
    throw new OsHubAuthError(401, 'APPROVAL_MALFORMED', 'Central approval token is malformed.');
  }
  const header = decodeBase64UrlJson(parts[0], 'APPROVAL_MALFORMED');
  const payload = decodeBase64UrlJson(parts[1], 'APPROVAL_MALFORMED');

  if (header.alg !== 'EdDSA' || header.typ !== APPROVAL_TYP || typeof header.kid !== 'string' || !header.kid.trim()) {
    throw new OsHubAuthError(401, 'APPROVAL_ALGORITHM_REJECTED', 'Invalid central approval header or algorithm.');
  }

  const pubKey = keyRing.get(header.kid.trim());
  if (!pubKey) {
    throw new OsHubAuthError(401, 'APPROVAL_KEY_UNTRUSTED', 'Central approval signing key is unknown or untrusted.');
  }

  let sigOk = false;
  try {
    sigOk = crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'), pubKey, Buffer.from(parts[2], 'base64url'));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    throw new OsHubAuthError(401, 'APPROVAL_SIGNATURE_INVALID', 'Central approval signature verification failed.');
  }

  if (payload.iss !== expectedIssuer) {
    throw new OsHubAuthError(403, 'APPROVAL_ISSUER_MISMATCH', 'Invalid approval issuer.');
  }
  if (payload.aud !== 'os' || payload.scope !== 'os.sensitive') {
    throw new OsHubAuthError(403, 'APPROVAL_SERVICE_MISMATCH', 'Approval does not match Vishant OS sensitive scope.');
  }
  if (!UUID_RE.test(String(payload.sub || '')) || !UUID_RE.test(String(payload.sid || '')) || !UUID_RE.test(String(payload.jti || ''))) {
    throw new OsHubAuthError(401, 'APPROVAL_CLAIMS_INVALID', 'Approval identity claims are invalid.');
  }
  if (!Number.isInteger(payload.epoch) || payload.epoch < 1) {
    throw new OsHubAuthError(401, 'APPROVAL_CLAIMS_INVALID', 'Approval session epoch is invalid.');
  }
  if (payload.sub !== grant.ownerId || payload.sid !== grant.sessionId || payload.epoch !== grant.sessionEpoch) {
    throw new OsHubAuthError(403, 'APPROVAL_SESSION_MISMATCH', 'Approval is bound to a different Hub session or epoch.');
  }

  const expectedHash = hashApprovalBody(expectedBody);
  const normExpectedVer = expectedVersion === null || expectedVersion === undefined || expectedVersion === '' ? null : String(expectedVersion);
  const normPayloadVer = payload.version === null || payload.version === undefined || payload.version === '' ? null : String(payload.version);
  if (
    payload.action !== expectedAction ||
    payload.method !== expectedMethod ||
    payload.target !== expectedTarget ||
    normPayloadVer !== normExpectedVer ||
    typeof payload.body_hash !== 'string' ||
    !/^[0-9a-f]{64}$/.test(payload.body_hash) ||
    !timingSafeHexEqual(payload.body_hash, expectedHash)
  ) {
    throw new OsHubAuthError(403, 'APPROVAL_MISMATCH', 'Central approval does not match the submitted action, target, version, or payload.');
  }

  const nowSec = Math.floor(nowMs() / 1000);
  if (
    !Number.isInteger(payload.iat) ||
    !Number.isInteger(payload.exp) ||
    payload.exp <= payload.iat ||
    payload.exp - payload.iat > MAX_APPROVAL_TTL_SEC
  ) {
    throw new OsHubAuthError(401, 'APPROVAL_TTL_INVALID', 'Approval lifetime exceeds allowed bounds.');
  }
  if (payload.iat > nowSec + CLOCK_SKEW_SEC) {
    throw new OsHubAuthError(401, 'APPROVAL_CLOCK_SKEW', 'Approval issued-at exceeds allowed clock skew.');
  }
  if (nowSec >= payload.exp) {
    throw new OsHubAuthError(401, 'APPROVAL_EXPIRED', 'Central approval has expired. Confirm the action again.');
  }

  // Independently verify approval kid + live Hub session/epoch/OS window before consuming
  const live = await verifyLiveHubSession({
    hubOrigin,
    internalSecret,
    ownerId: payload.sub,
    sessionId: payload.sid,
    sessionEpoch: payload.epoch,
    kid: grant.kid,
    approvalKid: header.kid.trim(),
  });
  if (!live.active) {
    if (live.reason === 'os_hub_disabled') {
      throw new OsHubAuthError(503, 'OS_HUB_DISABLED', 'Vishant OS Hub integration is disabled.');
    }
    if (live.reason === 'key_revoked') {
      throw new OsHubAuthError(401, 'APPROVAL_KEY_UNTRUSTED', 'Hub signing key has been revoked.');
    }
    throw new OsHubAuthError(401, 'APPROVAL_SESSION_REVOKED', 'Linked Hub session or OS window is inactive.');
  }

  // Atomic single-use jti consumption
  const consumed = await consumeJtiAtomically(sql, {
    jti: payload.jti,
    tokenType: 'approval',
    action: expectedAction,
    sessionId: payload.sid,
    expSec: payload.exp,
  });
  if (!consumed) {
    throw new OsHubAuthError(401, 'APPROVAL_REPLAYED', 'Central approval has already been used.');
  }

  return {
    ownerId: payload.sub,
    sessionId: payload.sid,
    sessionEpoch: payload.epoch,
    action: payload.action,
    method: payload.method,
    target: payload.target,
    version: normPayloadVer,
    jti: payload.jti,
    kid: header.kid.trim(),
    iat: payload.iat,
    exp: payload.exp,
  };
}

export function verifyOsHubLogoutRequest(req, rawBody, { env = process.env } = {}) {
  assertNoBrowserOrigin(req);
  const internalSecret = getInternalSecret(env);
  const ts = String(req.headers?.['x-os-ts'] || '').trim();
  const sig = String(req.headers?.['x-os-sig'] || '').trim().toLowerCase();
  const nowSec = Math.floor(nowMs() / 1000);
  const expectedSig = crypto
    .createHmac('sha256', internalSecret)
    .update(`${ts}:${rawBody}`, 'utf8')
    .digest('hex');

  if (
    !/^\d+$/.test(ts) ||
    Math.abs(nowSec - Number(ts)) > HMAC_WINDOW_SEC ||
    !/^[0-9a-f]{64}$/.test(sig) ||
    !timingSafeHexEqual(sig, expectedSig)
  ) {
    throw new OsHubAuthError(401, 'INTERNAL_AUTH_FAILED', 'Invalid Hub logout signature.');
  }

  let data = null;
  try {
    data = JSON.parse(rawBody);
  } catch {
    data = null;
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new OsHubAuthError(400, 'INVALID_BODY', 'Invalid JSON body.');
  }
  return {
    ownerId: UUID_RE.test(String(data.ownerId || '')) ? String(data.ownerId) : null,
    sessionId: UUID_RE.test(String(data.sessionId || '')) ? String(data.sessionId) : null,
    sessionEpoch: Number.isInteger(data.sessionEpoch) && data.sessionEpoch >= 1 ? data.sessionEpoch : null,
    all: data.all === true,
  };
}
