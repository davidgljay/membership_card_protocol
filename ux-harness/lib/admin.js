// Admin routes sit behind Cloudflare Access (see the setup guide, step 6). As a second lock, every admin
// function checks Access's signed token itself. If ACCESS_TEAM_DOMAIN and ACCESS_AUD are set, the token's
// signature and audience are verified; otherwise its presence is required. ADMIN_LOCAL=1 (in .dev.vars
// only) allows local development without Access.
import { bad } from './util.js';

let certsCache = { at: 0, keys: [] };

async function accessKeys(team) {
  if (Date.now() - certsCache.at < 3600_000 && certsCache.keys.length) return certsCache.keys;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  const { keys } = await r.json();
  certsCache = { at: Date.now(), keys };
  return keys;
}

const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function verifyJwt(token, env) {
  const [h, p, sig] = token.split('.');
  if (!sig) return false;
  const header = JSON.parse(new TextDecoder().decode(b64url(h)));
  const payload = JSON.parse(new TextDecoder().decode(b64url(p)));
  const jwk = (await accessKeys(env.ACCESS_TEAM_DOMAIN)).find((k) => k.kid === header.kid);
  if (!jwk) return false;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(sig), new TextEncoder().encode(`${h}.${p}`));
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  return ok && aud.includes(env.ACCESS_AUD) && payload.exp * 1000 > Date.now();
}

export async function requireAdmin(request, env) {
  if (env.ADMIN_LOCAL === '1') return null;
  const token = request.headers.get('cf-access-jwt-assertion');
  if (!token) return bad('Not allowed', 403);
  if (env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD && !(await verifyJwt(token, env).catch(() => false))) return bad('Not allowed', 403);
  return null;
}
