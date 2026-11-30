// POST /api/session/:id/mark  { kind: 'task' | 'done' | 'recording', value?, screens? }
import { json, bad, getSession, now } from '../../../../lib/util.js';

const RECORDING = ['none', 'camera', 'camera-stopped', 'unavailable'];

export async function onRequestPost({ request, env, params }) {
  const s = await getSession(env, params.id);
  if (!s) return bad('Unknown session', 404);
  const b = await request.json().catch(() => ({}));
  const t = now();
  if (b.kind === 'task') await env.DB.prepare('UPDATE sessions SET task_at = COALESCE(task_at, ?), last_seen_at = ? WHERE id = ?').bind(t, t, s.id).run();
  else if (b.kind === 'done') await env.DB.prepare('UPDATE sessions SET done_at = COALESCE(done_at, ?), last_seen_at = ?, screens = ? WHERE id = ?')
    .bind(t, t, JSON.stringify(Array.isArray(b.screens) ? b.screens.slice(0, 500) : []), s.id).run();
  else if (b.kind === 'recording' && RECORDING.includes(b.value)) await env.DB.prepare('UPDATE sessions SET recording = ?, last_seen_at = ? WHERE id = ?').bind(b.value, t, s.id).run();
  else return bad('Unknown mark');
  return json({ ok: true });
}
