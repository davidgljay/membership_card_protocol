// POST /api/session/:id/events?seq=N   body: JSON array of rrweb events (plus harness markers)
import { json, bad, getSession, readLimited, LIMITS, now, pad } from '../../../../lib/util.js';

export async function onRequestPost({ request, env, params }) {
  const s = await getSession(env, params.id);
  if (!s) return bad('Unknown session', 404);
  const seq = Number(new URL(request.url).searchParams.get('seq'));
  if (!Number.isInteger(seq) || seq < 0 || seq > 100000) return bad('Bad seq');
  const buf = await readLimited(request, LIMITS.events);
  if (!buf) return bad('Too large', 413);
  await env.SESSIONS.put(`sessions/${s.id}/events/${pad(seq)}.json`, buf, { httpMetadata: { contentType: 'application/json' } });
  await env.DB.prepare('UPDATE sessions SET last_seen_at = ?, event_chunks = MAX(event_chunks, ?) WHERE id = ?').bind(now(), seq + 1, s.id).run();
  return json({ ok: true });
}
