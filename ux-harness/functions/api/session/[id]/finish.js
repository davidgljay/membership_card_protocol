// POST /api/session/:id/finish  { q1..q5 } → saves answers, marks finished, sends both emails (once).
import { json, bad, getSession, now, LIMITS } from '../../../../lib/util.js';
import { sendFinishEmails } from '../../../../lib/email.js';

export async function onRequestPost({ request, env, params, waitUntil }) {
  const s = await getSession(env, params.id);
  if (!s) return bad('Unknown session', 404);
  const b = await request.json().catch(() => ({}));
  const a = {};
  for (let i = 1; i <= 5; i++) a[`q${i}`] = String(b[`q${i}`] || '').slice(0, LIMITS.text);
  const t = now();
  await env.DB.prepare('INSERT OR REPLACE INTO answers (session_id, q1, q2, q3, q4, q5, saved_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(s.id, a.q1, a.q2, a.q3, a.q4, a.q5, t).run();
  const first = !s.finished_at;
  await env.DB.prepare('UPDATE sessions SET finished_at = COALESCE(finished_at, ?), last_seen_at = ? WHERE id = ?').bind(t, t, s.id).run();
  if (first) {
    const participant = await env.DB.prepare('SELECT * FROM participants WHERE token = ?').bind(s.token).first();
    waitUntil(sendFinishEmails(env, { participant, session: { ...s, finished_at: t }, answers: a }));
  }
  return json({ ok: true });
}
