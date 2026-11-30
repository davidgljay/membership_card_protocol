// GET  /api/session/start?token=…  → { name }  (checks the link; creates nothing)
// POST /api/session/start  { token, device } → { sessionId, name }
import { json, bad, randomId, now } from '../../../lib/util.js';

export async function onRequestGet({ request, env }) {
  const token = new URL(request.url).searchParams.get('token') || '';
  if (!/^[A-Za-z0-9_-]{8,40}$/.test(token)) return bad('This link isn’t valid', 404);
  const p = await env.DB.prepare('SELECT name FROM participants WHERE token = ?').bind(token).first();
  return p ? json({ name: p.name }) : bad('This link isn’t valid', 404);
}

export async function onRequestPost({ request, env }) {
  const body = await request.json().catch(() => ({}));
  const token = String(body.token || '');
  if (!/^[A-Za-z0-9_-]{8,40}$/.test(token)) return bad('This link isn’t valid', 404);
  const p = await env.DB.prepare('SELECT token, name FROM participants WHERE token = ?').bind(token).first();
  if (!p) return bad('This link isn’t valid', 404);
  const id = randomId();
  const t = now();
  await env.DB.prepare('INSERT INTO sessions (id, token, started_at, last_seen_at, device) VALUES (?, ?, ?, ?, ?)')
    .bind(id, token, t, t, String(body.device || '').slice(0, 400)).run();
  return json({ sessionId: id, name: p.name });
}
