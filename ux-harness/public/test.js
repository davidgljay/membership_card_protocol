// Participant flow for the wallet user test: welcome → what you're looking at → optional recording →
// scenario → the prototype (until Done) → five questions → thanks.
// Click/tap/pointer replay (rrweb) and the optional camera+voice recording upload every ~5 seconds,
// so a closed tab loses at most a few seconds.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const token = (location.pathname.match(/\/t\/([A-Za-z0-9_-]+)/) || [])[1] || new URLSearchParams(location.search).get('t') || '';
  let copy, first = 'there', sessionId = null;

  // ---------- small helpers ----------
  const fill = (s) => String(s).replace(/\{first\}/g, first.replace(/[<>&]/g, ''));
  async function api(path, opts = {}) {
    const r = await fetch(path, { ...opts, headers: { 'content-type': 'application/json', ...(opts.headers || {}) } });
    if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status });
    return r.json();
  }
  // Retry an upload a few times; uploads run one at a time per stream so order is kept.
  function queue() {
    let chain = Promise.resolve();
    return (fn) => (chain = chain.then(async () => {
      for (let i = 0; i < 4; i++) { try { return await fn(); } catch (e) { await new Promise((r) => setTimeout(r, 800 * (i + 1))); } }
    }));
  }
  const uploadEvents = queue(), uploadMedia = queue();

  function show(key, { progress, extra = '', buttons } = {}) {
    const sec = copy[key];
    const btns = (buttons || sec.buttons).map((b, i) => `<button class="btn ${i === 0 ? 'btn--accent' : 'btn--outline'}" data-i="${i}" type="button">${fill(b)}</button>`).join('');
    $('step').innerHTML = `<img class="logo" src="/img/logo.png" alt="">${progress ? `<div class="progress">${progress}</div>` : ''}${fill(sec.html)}${extra}${btns ? `<div class="buttons">${btns}</div>` : ''}`;
    $('step').hidden = false; $('test').hidden = true;
    window.scrollTo(0, 0);
    const h = $('step').querySelector('h1'); if (h) { h.tabIndex = -1; h.focus({ preventScroll: true }); }
    return new Promise((resolve) => $('step').querySelectorAll('.buttons .btn').forEach((b) => b.addEventListener('click', () => resolve(Number(b.dataset.i)))));
  }

  // ---------- replay recording (rrweb) ----------
  let events = [], seq = 0, stopRrweb = null;
  function flushEvents(beacon) {
    if (!sessionId || !events.length) return;
    const batch = events; events = [];
    const url = `/api/session/${sessionId}/events?seq=${seq++}`;
    const body = JSON.stringify(batch);
    if (beacon && navigator.sendBeacon && body.length < 60000) { navigator.sendBeacon(url, new Blob([body], { type: 'application/json' })); return; }
    uploadEvents(() => fetch(url, { method: 'POST', body, headers: { 'content-type': 'application/json' } }).then((r) => { if (!r.ok) throw new Error(); }));
  }
  function startReplay() {
    if (!window.rrweb) return;
    stopRrweb = rrweb.record({
      emit: (e) => events.push(e),
      maskAllInputs: true,                 // what people type isn't kept in the replay
      sampling: { mousemove: 50, scroll: 150, input: 'last' },
      recordCanvas: false,
      collectFonts: true,
    });
    setInterval(() => flushEvents(false), 5000);
    addEventListener('pagehide', () => flushEvents(true));
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') flushEvents(true); });
  }
  const mark = (tag, payload = {}) => { try { rrweb.record.addCustomEvent(tag, payload); } catch {} };

  // ---------- camera + voice (optional) ----------
  let stream = null, recorder = null, mediaSeq = 0, recStart = 0;
  function pickMime() {
    const types = ['video/webm;codecs=vp8,opus', 'video/webm', 'video/mp4;codecs=avc1,mp4a', 'video/mp4'];
    return (window.MediaRecorder && types.find((t) => MediaRecorder.isTypeSupported(t))) || '';
  }
  async function startCamera() {
    if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) return false;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'user', width: { ideal: 480 }, height: { ideal: 360 }, frameRate: { ideal: 15, max: 20 } },
        audio: { echoCancellation: true, noiseSuppression: true },
      });
    } catch { return false; }
    const mime = pickMime();
    const rec = recorder = new MediaRecorder(stream, { ...(mime ? { mimeType: mime } : {}), videoBitsPerSecond: 350_000, audioBitsPerSecond: 48_000 });
    recStart = Date.now();
    rec.ondataavailable = (e) => {
      if (!e.data || !e.data.size || !sessionId) return;
      const n = mediaSeq++, type = (rec.mimeType || mime || 'video/webm');
      uploadMedia(() => fetch(`/api/session/${sessionId}/media?seq=${n}&start=${recStart}`, { method: 'POST', body: e.data, headers: { 'content-type': type } })
        .then((r) => { if (!r.ok) throw new Error(); }));
    };
    rec.start(5000);
    mark('recording', { state: 'started', start: recStart });
    $('selfview').srcObject = stream;
    $('rec').hidden = false;
    return true;
  }
  function stopCamera(reason) {
    if (recorder && recorder.state !== 'inactive') recorder.stop();
    stream?.getTracks().forEach((t) => t.stop());
    $('rec').hidden = true;
    if (recorder) mark('recording', { state: 'stopped', reason });
    if (recorder && reason === 'participant') { api(`/api/session/${sessionId}/mark`, { method: 'POST', body: JSON.stringify({ kind: 'recording', value: 'camera-stopped' }) }).catch(() => {}); }
    recorder = null; stream = null;
  }

  // ---------- the test ----------
  const screens = [];
  let taskDone = false;
  function runTest() {
    return new Promise((resolve) => {
      $('step').hidden = true; $('test').hidden = false;
      $('done').textContent = copy.done_button.text;
      $('recstop').textContent = copy.rec_on.text.split('·').pop().trim() || 'Stop';
      $('recstop').setAttribute('aria-label', copy.rec_on.text);
      $('recstop').onclick = () => stopCamera('participant');
      addEventListener('message', (e) => {
        if (e.origin !== location.origin || !e.data || e.data.source !== 'wallet-prototype') return;
        if (e.data.type === 'screen') { screens.push([Date.now(), e.data.id]); mark('screen', { id: e.data.id }); }
        if (e.data.type === 'task' && !taskDone) {
          taskDone = true; mark('task', { id: e.data.id });
          api(`/api/session/${sessionId}/mark`, { method: 'POST', body: JSON.stringify({ kind: 'task' }) }).catch(() => {});
        }
      });
      $('proto').src = '/prototype/?test=1';
      mark('test', { state: 'started' });
      $('done').onclick = async () => {
        const sec = copy.done_confirm;
        $('modal-body').innerHTML = `${fill(sec.html)}<div class="buttons">${sec.buttons.map((b, i) => `<button class="btn ${i === 0 ? 'btn--accent' : 'btn--outline'}" data-i="${i}" type="button">${b}</button>`).join('')}</div>`;
        $('modal').hidden = false;
        const i = await new Promise((r) => $('modal-body').querySelectorAll('.btn').forEach((b) => b.addEventListener('click', () => r(Number(b.dataset.i)))));
        $('modal').hidden = true;
        if (i !== 0) return;
        mark('done', { task: taskDone });
        api(`/api/session/${sessionId}/mark`, { method: 'POST', body: JSON.stringify({ kind: 'done', screens }) }).catch(() => {});
        $('proto').src = 'about:blank';
        resolve();
      };
    });
  }

  async function survey() {
    const sec = copy.survey;
    const fields = sec.questions.map((q, i) => `<label class="q" for="q${i + 1}">${i + 1}. ${q}</label><textarea id="q${i + 1}" name="q${i + 1}"></textarea>`).join('');
    await show('survey', { progress: 'Step 4 of 4', extra: `${fields}<p class="error" id="err" hidden></p>` });
    const btn = $('step').querySelector('.buttons .btn');
    for (;;) {
      const answers = {};
      sec.questions.forEach((_, i) => { answers[`q${i + 1}`] = $(`q${i + 1}`).value.trim(); });
      btn.disabled = true; $('err').hidden = true;
      try {
        flushEvents(false);
        await api(`/api/session/${sessionId}/finish`, { method: 'POST', body: JSON.stringify(answers) });
        return;
      } catch {
        // Keep what they wrote and let them try again.
        btn.disabled = false; $('err').hidden = false; $('err').textContent = 'That didn’t send. Check your connection and try again.';
        await new Promise((r) => btn.addEventListener('click', r, { once: true }));
      }
    }
  }

  // ---------- the flow ----------
  async function main() {
    copy = await fetch('/copy.json').then((r) => r.json());
    let who;
    try { who = await api(`/api/session/start?token=${encodeURIComponent(token)}`); }
    catch { $('step').innerHTML = `<img class="logo" src="/img/logo.png" alt="">${copy.invalid.html}`; return; }
    first = (who.name || '').trim().split(/\s+/)[0] || 'there';

    await show('welcome', { progress: 'Step 1 of 4' });
    const s = await api('/api/session/start', { method: 'POST', body: JSON.stringify({ token, device: `${navigator.userAgent} · ${screen.width}×${screen.height}` }) });
    sessionId = s.sessionId;
    startReplay();

    await show('wireframes', { progress: 'Step 1 of 4' });
    const choice = await show('recording', { progress: 'Step 2 of 4' });
    if (choice === 0) {
      const ok = await startCamera();
      if (!ok) {
        api(`/api/session/${sessionId}/mark`, { method: 'POST', body: JSON.stringify({ kind: 'recording', value: 'unavailable' }) }).catch(() => {});
        await show('recording_denied', { progress: 'Step 2 of 4' });
      }
    }
    await show('scenario', { progress: 'Step 3 of 4' });
    await runTest();
    stopCamera('done');
    await survey();
    await show('thanks', { buttons: [] });
    mark('finished');
    flushEvents(false);
    setTimeout(() => { try { stopRrweb?.(); } catch {} flushEvents(false); }, 1500);
  }
  main().catch((e) => { console.error(e); $('step').innerHTML = '<p class="error">Something went wrong loading the test. Please refresh the page.</p>'; });
})();
