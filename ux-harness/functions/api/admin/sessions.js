// GET /api/admin/sessions → all sessions, newest first
import { json } from '../../../lib/util.js';
import { requireAdmin } from '../../../lib/admin.js';

export async function onRequestGet({ request, env }) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  const { results } = await env.DB.prepare(`
    SELECT s.id, s.started_at, s.last_seen_at, s.task_at, s.done_at, s.finished_at, s.recording, s.device,
           p.name, p.community, p.email
    FROM sessions s JOIN participants p ON p.token = s.token ORDER BY s.started_at DESC`).all();
  return json(results);
}
