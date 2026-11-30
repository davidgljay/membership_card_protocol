// GET /api/admin/sessions/:id/events → every recorded event chunk merged into one array, in order
import { requireAdmin } from '../../../../../lib/admin.js';
import { listKeys } from '../../../../../lib/r2.js';

export async function onRequestGet({ request, env, params }) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  const keys = await listKeys(env.SESSIONS, `sessions/${params.id}/events/`);
  const parts = [];
  for (const k of keys) {
    const o = await env.SESSIONS.get(k);
    if (!o) continue;
    const t = (await o.text()).trim();
    if (t.length > 2) parts.push(t.slice(1, -1)); // strip [ ]
  }
  return new Response(`[${parts.filter(Boolean).join(',')}]`, { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}
