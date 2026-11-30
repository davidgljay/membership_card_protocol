// Shared helpers for the harness's Pages Functions.

export const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export const bad = (msg, status = 400) => json({ error: msg }, status);

// 128-bit random id, URL-safe.
export function randomId(bytes = 16) {
  const a = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...a)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const now = () => Date.now();

// Look up a live session by id (the id is the upload credential). Finished sessions still accept late chunks.
export async function getSession(env, id) {
  if (!id || !/^[A-Za-z0-9_-]{16,40}$/.test(id)) return null;
  return env.DB.prepare('SELECT * FROM sessions WHERE id = ?').bind(id).first();
}

export const LIMITS = { events: 3 * 1024 * 1024, media: 12 * 1024 * 1024, text: 8000 };

export async function readLimited(request, max) {
  const len = Number(request.headers.get('content-length') || 0);
  if (len > max) return null;
  const buf = await request.arrayBuffer();
  return buf.byteLength > max ? null : buf;
}

export const pad = (n) => String(n).padStart(6, '0');
