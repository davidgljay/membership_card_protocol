// GET    /api/admin/sessions/:id → session, participant, answers, media info
// DELETE /api/admin/sessions/:id → deletes its recordings (R2) and rows (D1)
import { json, bad } from '../../../../lib/util.js';
import { requireAdmin } from '../../../../lib/admin.js';
import { deleteSession } from '../../../../lib/r2.js';
import { QUESTIONS } from '../../../../lib/email.js';

export async function onRequest({ request, env, params }) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  const s = await env.DB.prepare('SELECT * FROM sessions WHERE id = ?').bind(params.id).first();
  if (!s) return bad('Not found', 404);
  if (request.method === 'DELETE') return json({ ok: true, files: await deleteSession(env, s.id) });
  if (request.method !== 'GET') return bad('Method not allowed', 405);
  const p = await env.DB.prepare('SELECT * FROM participants WHERE token = ?').bind(s.token).first();
  const a = await env.DB.prepare('SELECT * FROM answers WHERE session_id = ?').bind(s.id).first();
  const m = await env.DB.prepare('SELECT COUNT(*) AS chunks, MIN(start_ms) AS start_ms, MAX(mime) AS mime, SUM(bytes) AS bytes FROM media WHERE session_id = ?').bind(s.id).first();
  return json({
    session: { ...s, screens: s.screens ? JSON.parse(s.screens) : [] },
    participant: p,
    answers: QUESTIONS.map((q, i) => ({ q, a: a?.[`q${i + 1}`] || '' })),
    media: m && m.chunks ? m : null,
  });
}
