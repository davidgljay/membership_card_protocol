// Admin pages: make links, list sessions, review one session. Protected by Cloudflare Access.
window.Admin = (() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const when = (ms) => ms ? new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '—';
  const dur = (a, b) => (a && b) ? `${Math.max(1, Math.round((b - a) / 60000))} min` : '—';
  const clock = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
  async function api(path, opts = {}) {
    const r = await fetch(path, { ...opts, headers: { 'content-type': 'application/json' } });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
    return body;
  }
  const copyText = async (t, btn) => { try { await navigator.clipboard.writeText(t); btn.textContent = 'Copied'; setTimeout(() => (btn.textContent = 'Copy'), 1500); } catch { prompt('Copy this link', t); } };

  // Screen IDs from the prototype (App.tsx), for readable timelines.
  const SCREENS = {
    SMS: 'Text message from Jo', J1: 'Invite review', J4: 'Save to your phone', J4E: 'Add to existing wallet', J4S: 'Save (slow)',
    J5: 'You’re in', J5N: 'Notification ask', J6: 'Leaving for the site', J2: 'Couldn’t verify', J3: 'Invite ended', J3F: 'Invite full',
    L1: 'Log in with your card', L2: 'Choose a card', L3: 'No card', L4: 'Logged in', SITE: 'Volunteer shifts site', SITEOK: 'Signed up (task done)',
    C0: 'No cards', C1: 'My Cards', C1S: 'My Cards (search)', C2: 'Card detail', C3: 'Card info & history', C3N: 'Your name on this card',
    C11: 'Someone else’s card', C12: 'Add a resource', M1: 'Messages', M2: 'A message', MU: 'Cards you don’t know', M4: 'Contacts',
    S1: 'Settings', S2: 'Backup & recovery', S2A: 'Recovery alert', S2C: 'Card may be compromised', S2X: 'Get your cards back', S3: 'Devices & apps', S4: 'Report a bug', S5: 'Notifications',
  };

  async function home() {
    const people = $('people'), list = $('sessionlist');
    async function load() {
      const [ps, ss] = await Promise.all([api('/api/admin/participants'), api('/api/admin/sessions')]);
      people.innerHTML = ps.map((p) => `<tr>
        <td><strong>${esc(p.name)}</strong><div class="small muted">${esc(p.email || '')}${p.note ? ` · ${esc(p.note)}` : ''}</div></td>
        <td>${esc(p.community || '')}</td>
        <td class="small"><code>${esc(p.link)}</code> <button class="btn btn--outline sm" data-copy="${esc(p.link)}" type="button">Copy</button></td>
        <td>${p.last_finished ? '<span class="pill ok">Finished</span>' : p.sessions ? '<span class="pill">Started</span>' : '<span class="pill">Not opened</span>'}</td>
        <td><button class="btn btn--outline sm danger" data-del="${esc(p.token)}" data-name="${esc(p.name)}" type="button">Remove</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">No one yet.</td></tr>';
      list.innerHTML = ss.map((s) => `<tr>
        <td><strong>${esc(s.name)}</strong><div class="small muted">${esc(s.community || '')}</div></td>
        <td>${when(s.started_at)}</td><td>${dur(s.started_at, s.finished_at || s.last_seen_at)}</td>
        <td>${s.task_at ? '<span class="pill ok">Yes</span>' : '<span class="pill">No</span>'}</td>
        <td>${s.finished_at ? '<span class="pill ok">Yes</span>' : '<span class="pill">Not finished</span>'}</td>
        <td>${esc(s.recording)}</td>
        <td><a href="/admin/session.html?id=${encodeURIComponent(s.id)}">Review →</a></td></tr>`).join('') || '<tr><td colspan="7" class="muted">No sessions yet.</td></tr>';
    }
    document.addEventListener('click', async (e) => {
      const c = e.target.closest('[data-copy]'); if (c) return copyText(c.dataset.copy, c);
      const d = e.target.closest('[data-del]');
      if (d && confirm(`Remove ${d.dataset.name}? Their link stops working and all their sessions and recordings are deleted. This can’t be undone.`)) {
        await api(`/api/admin/participants?token=${encodeURIComponent(d.dataset.del)}`, { method: 'DELETE' }); load();
      }
    });
    $('make').addEventListener('submit', async (e) => {
      e.preventDefault(); $('makeerr').textContent = '';
      const f = Object.fromEntries(new FormData(e.target));
      try {
        const r = await api('/api/admin/participants', { method: 'POST', body: JSON.stringify(f) });
        $('newlink').innerHTML = `<div class="newlink"><span>Link for <strong>${esc(f.name)}</strong>:</span><code>${esc(r.link)}</code><button class="btn btn--accent sm" data-copy="${esc(r.link)}" type="button">Copy</button></div>`;
        e.target.reset(); load();
      } catch (err) { $('makeerr').textContent = err.message; }
    });
    load().catch((e) => { people.innerHTML = `<tr><td colspan="5" class="error">${esc(e.message)}</td></tr>`; });
  }

  async function session() {
    const id = new URLSearchParams(location.search).get('id');
    const d = await api(`/api/admin/sessions/${encodeURIComponent(id)}`);
    const s = d.session, p = d.participant || {};
    document.title = `${p.name} · UX tests`;
    $('who').textContent = `${p.name}${p.community ? ` · ${p.community}` : ''}`;
    $('meta').textContent = `${when(s.started_at)} · ${dur(s.started_at, s.finished_at || s.last_seen_at)} · shift sign-up: ${s.task_at ? 'yes' : 'no'} · ${s.finished_at ? 'finished' : 'not finished'} · recording: ${s.recording} · ${s.device || ''}`;
    $('answers').innerHTML = d.answers.map((x) => `<dt>${esc(x.q)}</dt><dd>${esc(x.a) || '<span class="muted">—</span>'}</dd>`).join('');
    $('del').onclick = async () => {
      if (!confirm(`Delete this session for ${p.name}? The replay, camera recording and answers are removed for good.`)) return;
      await api(`/api/admin/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }); location.href = '/admin/';
    };

    const events = await fetch(`/api/admin/sessions/${encodeURIComponent(id)}/events`).then((r) => r.json());
    events.sort((a, b) => a.timestamp - b.timestamp);
    const el = $('player');
    if (events.length < 2) { el.innerHTML = '<p class="muted">No replay was recorded.</p>'; return; }
    const t0 = events[0].timestamp;
    el.innerHTML = '';
    const Player = window.rrwebPlayer.default || window.rrwebPlayer;
    const meta = events.find((e) => e.type === 4)?.data || { width: 390, height: 760 };
    const height = Math.min(720, Math.round((el.clientWidth || 760) * meta.height / meta.width));
    const width = Math.min(el.clientWidth || 760, Math.round(height * meta.width / meta.height) + 200);
    const player = new Player({ target: el, props: { events, width, height, autoPlay: false, showController: true, skipInactive: true, mouseTail: { strokeStyle: '#3f7a13' } } });

    window._player = () => player;
    // Timeline from the harness's markers (type 5 = custom event).
    const items = events.filter((e) => e.type === 5).map((e) => {
      const { tag, payload = {} } = e.data;
      const label = tag === 'screen' ? (SCREENS[payload.id] || payload.id)
        : tag === 'task' ? '✓ Signed up for a shift' : tag === 'done' ? 'Pressed Done' : tag === 'test' ? 'Prototype opened'
        : tag === 'recording' ? `Camera ${payload.state}${payload.reason === 'participant' ? ' by participant' : ''}` : tag === 'finished' ? 'Sent answers' : tag;
      return { ms: e.timestamp - t0, label, key: tag !== 'screen' };
    });
    $('timeline').innerHTML = items.map((x) => `<li class="${x.key ? 'key' : ''}" data-ms="${x.ms}"><span class="t">${clock(x.ms)}</span><span>${esc(x.label)}</span></li>`).join('') || '<li class="muted">No markers</li>';
    $('timeline').addEventListener('click', (e) => { const li = e.target.closest('li[data-ms]'); if (li) player.goto(Number(li.dataset.ms), false); });

    // Camera + voice, kept in step with the replay.
    if (!d.media) { $('camnote').textContent = 'No camera recording for this session.'; return; }
    $('camnote').textContent = 'Loading the camera recording…';
    const blob = await fetch(`/api/admin/sessions/${encodeURIComponent(id)}/media`).then((r) => r.blob());
    const cam = $('cam');
    cam.src = URL.createObjectURL(blob); cam.hidden = false;
    $('camnote').textContent = 'The video follows the replay. Use the replay’s controls to play, pause and jump.';
    const offset = (t0 - d.media.start_ms) / 1000; // replay time 0 = this many seconds into the video
    let replayMs = 0;
    const want = () => Math.max(0, offset + replayMs / 1000);
    player.addEventListener('ui-update-current-time', (e) => {
      replayMs = e.payload;
      if (Math.abs(cam.currentTime - want()) > 0.7) cam.currentTime = want();
    });
    player.addEventListener('ui-update-player-state', (e) => {
      if (e.payload === 'playing') { cam.currentTime = want(); cam.play().catch(() => {}); } else cam.pause();
    });
  }

  window._player = () => null;
  return { home, session: () => session().catch((e) => { document.querySelector('.wrap').insertAdjacentHTML('afterbegin', `<p class="error">${esc(e.message)}</p>`); }) };
})();
