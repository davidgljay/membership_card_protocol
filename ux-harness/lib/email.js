import copy from './copy.json';

// Emails go through Resend's HTTP API. EMAIL_MODE "test" (the default) sends everything to NOTIFY_EMAIL only;
// "live" sends the participant's thank-you to them with David cc'd. Without RESEND_API_KEY (local dev),
// emails are logged instead of sent.
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

async function send(env, { to, cc, subject, html, text }) {
  if (!env.RESEND_API_KEY) { console.log('[email, not sent]', JSON.stringify({ to, cc, subject, text })); return { skipped: true }; }
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.FROM_EMAIL, to, cc, reply_to: env.NOTIFY_EMAIL, subject, html, text }),
  });
  if (!r.ok) console.log('[email failed]', r.status, await r.text());
  return { ok: r.ok };
}

export const QUESTIONS = copy.questions;

// The thank-you email's subject and body come from COPY.md (section email_thanks).
function thanksEmail(first) {
  const lines = copy.email_thanks.replace(/\{first\}/g, first).split('\n');
  const subject = lines[0].replace(/^Subject:\s*/, '').trim();
  const text = lines.slice(1).join('\n').trim();
  const html = text.split(/\n\s*\n/).map((p) => `<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('');
  return { subject, text, html };
}

export async function sendFinishEmails(env, { participant, session, answers }) {
  const review = `${env.SITE_URL}/admin/session.html?id=${encodeURIComponent(session.id)}`;
  const mins = Math.round(((session.finished_at || Date.now()) - session.started_at) / 60000);
  const qa = QUESTIONS.map((q, i) => ({ q, a: answers?.[`q${i + 1}`] || '' }));
  const notice = {
    to: [env.NOTIFY_EMAIL],
    subject: `UX test finished: ${participant.name}${participant.community ? ` (${participant.community})` : ''}`,
    text: `${participant.name} finished the wallet test in about ${mins} min.\nRecording: ${session.recording}\nShift sign-up: ${session.task_at ? 'yes' : 'no'}\n\n${qa.map((x) => `${x.q}\n${x.a || '—'}`).join('\n\n')}\n\nReview: ${review}`,
    html: `<p><b>${esc(participant.name)}</b> finished the wallet test in about ${mins} min.<br>Recording: ${esc(session.recording)} · Shift sign-up: ${session.task_at ? 'yes' : 'no'}</p>${qa.map((x) => `<p><b>${esc(x.q)}</b><br>${esc(x.a) || '—'}</p>`).join('')}<p><a href="${review}">Watch the session</a></p>`,
  };
  const first = (participant.name || '').split(' ')[0] || 'there';
  const t = thanksEmail(first);
  const live = env.EMAIL_MODE === 'live' && participant.email;
  const thanks = live
    ? { to: [participant.email], cc: [env.NOTIFY_EMAIL], ...t }
    : { to: [env.NOTIFY_EMAIL], ...t, subject: `[Test mode: would go to ${participant.email || 'no email on file'}] ${t.subject}` };
  await send(env, notice);
  if (live || participant.email) await send(env, thanks);
}
