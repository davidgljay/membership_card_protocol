// SPDX-License-Identifier: Apache-2.0
// Node HTTP server for the press (step 6.3): `node:http` requests become standard `Request`s for `handleHttp`, the same handler the Worker uses.
// No TLS here and no routing of its own: a deployment puts it behind its gateway (the OHTTP gateway or Tor, never a plaintext proxy).
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { handleHttp, type HttpOptions, type PressApi } from '../src/http.js';

export interface PressServer { server: Server; url: string; close(): Promise<void> }

function toRequest(inc: IncomingMessage, base: string): Request {
  const headers = new Headers();
  for (const [k, v] of Object.entries(inc.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  const method = inc.method ?? 'GET';
  const body = method === 'GET' || method === 'HEAD' ? undefined : (new ReadableStream({
    start(ctl) { inc.on('data', (c: Buffer) => ctl.enqueue(new Uint8Array(c))); inc.on('end', () => ctl.close()); inc.on('error', (e) => ctl.error(e)); },
    cancel() { inc.destroy(); },
  }));
  return new Request(base + (inc.url ?? '/'), { method, headers, body, ...(body ? { duplex: 'half' } : {}) } as RequestInit);
}

/** Serve `press` (a `NodePress`, or anything with its methods) over HTTP. The address counted against is the socket's unless `clientAddr` says otherwise. */
export async function servePress(press: PressApi, o: { port?: number; host?: string } & HttpOptions = {}): Promise<PressServer> {
  const server = createServer({ maxHeaderSize: 64 * 1024 }, async (inc, out) => {
    const req = toRequest(inc, 'http://press.local');
    const addr = inc.socket.remoteAddress;
    const res = await handleHttp(press, req, { clientAddr: (r) => o.clientAddr?.(r) ?? addr, ...(o.maxBody ? { maxBody: o.maxBody } : {}) });
    out.writeHead(res.status, Object.fromEntries((res.headers as unknown as { entries(): Iterable<[string, string]> }).entries()));
    out.end(Buffer.from(await res.arrayBuffer()));
    inc.resume();   // drain what a refused request did not read
  });
  await new Promise<void>((r) => server.listen(o.port ?? 0, o.host ?? '127.0.0.1', r));
  const a = server.address() as AddressInfo;
  return { server, url: `http://${o.host ?? '127.0.0.1'}:${a.port}`, close: () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); }) };
}
