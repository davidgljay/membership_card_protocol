// Turns COPY.md into copy.json (for the participant page) and lib/copy.json (for the emails).
// Each section: { html, buttons[], text, questions[] }.
import { readFileSync, writeFileSync } from 'node:fs';
const here = new URL('..', import.meta.url).pathname;
const md = readFileSync(here + 'COPY.md', 'utf8');

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const inline = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');

function render(lines) {
  const out = []; let list = null; let para = [];
  const flushPara = () => { if (para.length) out.push(`<p>${inline(para.join(' '))}</p>`); para = []; };
  const flushList = () => { if (list) out.push(`<${list.tag}>${list.items.map((i) => `<li>${inline(i)}</li>`).join('')}</${list.tag}>`); list = null; };
  for (const l of lines) {
    let m;
    if (!l.trim()) { flushPara(); flushList(); }
    else if ((m = l.match(/^#\s+(.*)/))) { flushPara(); flushList(); out.push(`<h1>${inline(m[1])}</h1>`); }
    else if ((m = l.match(/^-\s+(.*)/))) { flushPara(); if (!list || list.tag !== 'ul') { flushList(); list = { tag: 'ul', items: [] }; } list.items.push(m[1]); }
    else if ((m = l.match(/^\d+\.\s+(.*)/))) { flushPara(); if (!list || list.tag !== 'ol') { flushList(); list = { tag: 'ol', items: [] }; } list.items.push(m[1]); }
    else para.push(l.trim());
  }
  flushPara(); flushList();
  return out.join('\n');
}

const sections = {};
const parts = md.split(/^## /m).slice(1);
for (const part of parts) {
  const [head, ...rest] = part.split('\n');
  const key = (head.match(/`([a-z_]+)`/) || [])[1];
  if (!key) continue;
  const body = rest.join('\n').replace(/\n---\s*$/, '').trim().split('\n');
  const buttons = body.filter((l) => l.startsWith('→')).map((l) => l.slice(1).trim());
  const content = body.filter((l) => !l.startsWith('→'));
  const questions = content.filter((l) => /^\d+\.\s/.test(l)).map((l) => l.replace(/^\d+\.\s+/, ''));
  const contentNoQ = key === 'survey' ? content.filter((l) => !/^\d+\.\s/.test(l)) : content;
  sections[key] = { html: render(contentNoQ), buttons, text: content.join('\n').trim(), questions };
}
const needed = ['welcome', 'wireframes', 'recording', 'recording_denied', 'scenario', 'done_button', 'done_confirm', 'survey', 'thanks', 'invalid', 'rec_on', 'email_thanks'];
const missing = needed.filter((k) => !sections[k]);
if (missing.length) { console.error('COPY.md is missing sections:', missing.join(', ')); process.exit(1); }
if (sections.survey.questions.length !== 5) { console.error('The survey needs exactly 5 numbered questions.'); process.exit(1); }
writeFileSync(here + 'public/copy.json', JSON.stringify(sections, null, 1));
writeFileSync(here + 'lib/copy.json', JSON.stringify({ questions: sections.survey.questions, email_thanks: sections.email_thanks.text }, null, 1));
console.log('copy.json written:', Object.keys(sections).length, 'sections');
