// GET /api/admin/sessions/:id/media → the camera/voice recording, slices joined in order (streams)
import { requireAdmin } from '../../../../../lib/admin.js';

export async function onRequestGet({ request, env, params }) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  const { results } = await env.DB.prepare('SELECT key, mime FROM media WHERE session_id = ? ORDER BY seq').bind(params.id).all();
  if (!results.length) return new Response('No recording', { status: 404 });
  const { readable, writable } = new TransformStream();
  (async () => {
    const w = writable.getWriter();
    for (const r of results) {
      const o = await env.SESSIONS.get(r.key);
      if (o) await w.write(new Uint8Array(await o.arrayBuffer()));
    }
    await w.close();
  })();
  return new Response(readable, { headers: { 'content-type': results[0].mime.split(';')[0], 'cache-control': 'no-store' } });
}
