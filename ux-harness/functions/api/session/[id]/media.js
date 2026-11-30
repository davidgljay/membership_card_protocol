// POST /api/session/:id/media?seq=N&start=<ms>   body: one MediaRecorder slice (webm or mp4)
import { json, bad, getSession, readLimited, LIMITS, now, pad } from '../../../../lib/util.js';

export async function onRequestPost({ request, env, params }) {
  const s = await getSession(env, params.id);
  if (!s) return bad('Unknown session', 404);
  const q = new URL(request.url).searchParams;
  const seq = Number(q.get('seq')), start = Number(q.get('start'));
  if (!Number.isInteger(seq) || seq < 0 || seq > 100000 || !Number.isFinite(start)) return bad('Bad params');
  const mime = (request.headers.get('content-type') || 'application/octet-stream').slice(0, 80);
  if (!/^(video|audio)\//.test(mime)) return bad('Bad type');
  const buf = await readLimited(request, LIMITS.media);
  if (!buf) return bad('Too large', 413);
  const key = `sessions/${s.id}/media/${pad(seq)}.${mime.includes('mp4') ? 'mp4' : 'webm'}`;
  await env.SESSIONS.put(key, buf, { httpMetadata: { contentType: mime } });
  await env.DB.batch([
    env.DB.prepare('INSERT OR REPLACE INTO media (session_id, seq, key, start_ms, mime, bytes) VALUES (?, ?, ?, ?, ?, ?)').bind(s.id, seq, key, start, mime, buf.byteLength),
    env.DB.prepare("UPDATE sessions SET last_seen_at = ?, recording = CASE WHEN recording = 'none' THEN 'camera' ELSE recording END WHERE id = ?").bind(now(), s.id),
  ]);
  return json({ ok: true });
}
