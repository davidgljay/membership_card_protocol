export async function listKeys(bucket, prefix) {
  const keys = [];
  let cursor;
  do {
    const r = await bucket.list({ prefix, cursor });
    keys.push(...r.objects.map((o) => o.key));
    cursor = r.truncated ? r.cursor : undefined;
  } while (cursor);
  return keys.sort();
}

export async function deleteSession(env, id) {
  const keys = await listKeys(env.SESSIONS, `sessions/${id}/`);
  for (let i = 0; i < keys.length; i += 1000) await env.SESSIONS.delete(keys.slice(i, i + 1000));
  await env.DB.batch([
    env.DB.prepare('DELETE FROM media WHERE session_id = ?').bind(id),
    env.DB.prepare('DELETE FROM answers WHERE session_id = ?').bind(id),
    env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(id),
  ]);
  return keys.length;
}
