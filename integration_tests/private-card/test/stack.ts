// SPDX-License-Identifier: Apache-2.0
// The stack of the end-to-end suite: a press reached only over HTTP (the Node adapter behind a real server, or the Durable Object adapter behind the
// Worker in workerd), the SDK-side `HttpPress` client the verifier reads through, the world that builds requests like a wallet, and a logging relay:
// every HTTP message between any client and the press is recorded, so a test can scan all of it (matrix row 3).
import { HttpPress } from '../../../card-verifier/src/index.js';
import { scene, type Scene, type SceneOptions } from '../../../card-verifier/test/harness.js';
import { httpPress, type Send } from '../../../press-service/test/http-press.js';

export interface Rig { send: Send; hooks: object; base: string }
export interface Stack { s: Scene; log: string[]; press: ReturnType<typeof httpPress>; http: HttpPress; send: Send; rig: Rig }

/** Build a stack over `rig`. `opts` is the harness scene's: the policy document, extra policy members. */
export async function makeStack(rig: Rig, opts: Pick<SceneOptions, 'doc' | 'extra' | 'policyCreation'> = {}): Promise<Stack> {
  const log: string[] = [];
  const send: Send = async (req) => {
    const body = req.method === 'GET' ? '' : await req.clone().text();
    const res = await rig.send(req);
    const text = await res.clone().text();
    log.push(`${req.method} ${req.url}\n${[...(req.headers as unknown as Iterable<[string, string]>)].map(([k, v]) => `${k}: ${v}`).join('\n')}\n${body}\n--\n${res.status}\n${text}`);
    return res;
  };
  const press = httpPress(send, rig.hooks, rig.base);
  const http = new HttpPress({ baseUrl: rig.base, fetch: ((u: string, i?: RequestInit) => send(new Request(u, i))) as unknown as typeof fetch });
  const s = await scene({ ...opts, press: press as never, clients: { registry: http, blobs: http, press: http } });
  return { s, log, press, http, send, rig };
}
