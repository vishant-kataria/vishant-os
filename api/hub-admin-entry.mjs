import fs from 'node:fs';
import path from 'node:path';
import { getOsHubPublicOrigin, isOsHubTrustEnabled } from '../server/hub-auth.mjs';

// Branded /admin entry switch:
// - OS_HUB_TRUST_ENABLED=false OR ?native=1 -> serves untouched native admin/index.html (rollback safe)
// - OS_HUB_TRUST_ENABLED=true -> automatic 302 fixed-target redirect to https://admin.vishant.me/login?target=os
export default function handler(req, res, { env = process.env, adminHtmlPath = path.join(process.cwd(), 'admin', 'index.html') } = {}) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://assets.vishant.me/projects/; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
  );

  const forceNative = String(req.query?.native || '') === '1';
  const hubOrigin = getOsHubPublicOrigin(env);
  if (!forceNative && isOsHubTrustEnabled(env) && hubOrigin) {
    res.statusCode = 302;
    res.setHeader('Location', `${hubOrigin}/login?target=os`);
    return res.end();
  }

  const nativeHtml = fs.readFileSync(adminHtmlPath, 'utf8');
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  return res.end(nativeHtml);
}
