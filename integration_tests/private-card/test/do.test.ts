import { env, exports } from 'cloudflare:workers';
import { defineE2E } from './e2e-suite.js';
import { defineIssueE2E } from './issue-suite.js';

let n = 0;
// the Durable Object adapter in workerd, reached only through the Worker's fetch handler (a fresh DO per test: empty storage)
const doRig = async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  const name = 'e2e-' + ++n + '-' + Math.random();
  const front = (exports as unknown as { default: { fetch(r: Request): Promise<Response> } }).default;
  return { send: (r: Request) => { const h = new Headers(r.headers); h.set('x-press', name); return front.fetch(new Request(r, { headers: h })); }, hooks: ns.get(ns.idFromName(name)) as never, base: 'http://press.test' };
};
defineE2E('end to end over HTTP against the Durable Object adapter (workerd, through the Worker)', doRig);
defineIssueE2E('issuing a card through the SDKs over HTTP against the Durable Object adapter (workerd, through the Worker)', doRig);
