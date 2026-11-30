// GET  /api/admin/participants        → everyone invited, with session counts
// POST /api/admin/participants        { name, email, community, note } → { token, link }
// DELETE /api/admin/participants?token=…  → removes the person and all their sessions and recordings
import { json, bad, randomId, now } from '../../../lib/util.js';
import { requireAdmin } from '../../../lib/admin.js';
import { deleteSession } from '../../../lib/r2.js';

export async function onRequest({ request, env }) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  const site = env.SITE_URL || new URL(request.url).origin;

  if (request.method === 'GET') {
    const { results } = await env.DB.prepare(`
      SELECT p.*, COUNT(s.id) AS sessions, MAX(s.started_at) AS last_started, MAX(s.finished_at) AS last_finished
      FROM participants p LEFT JOIN sessions s ON s.token = p.token
      GROUP BY p.token ORDER BY p.created_at DESC`).all();
    return json(results.map((r) => ({ ...r, link: `${site}/t/${r.token}` })));
  }
  if (request.method === 'POST') {
    const b = await request.json().catch(() => ({}));
    const name = String(b.name || '').trim().slice(0, 120);
    if (!name) return bad('Name is required');
    const email = String(b.email || '').trim().slice(0, 200);
    if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return bad('That email doesn’t look right');
    const token = randomId(9); // 12 characters
    await env.DB.prepare('INSERT INTO participants (token, name, email, community, note, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(token, name, email || null, String(b.community || '').slice(0, 120) || null, String(b.note || '').slice(0, 1000) || null, now()).run();
    return json({ token, link: `${site}/t/${token}` });
  }
  if (request.method === 'DELETE') {
    const token = new URL(request.url).searchParams.get('token');
    const { results } = await env.DB.prepare('SELECT id FROM sessions WHERE token = ?').bind(token).all();
    for (const r of results) await deleteSession(env, r.id);
    await env.DB.prepare('DELETE FROM participants WHERE token = ?').bind(token).run();
    return json({ ok: true, sessions: results.length });
  }
  return bad('Method not allowed', 405);
}
