import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { promises as dns } from 'node:dns';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createObliviousFetcher, type FetcherDeps } from '../src/oblivious-fetch/fetcher.js';
import { createNodeResolver, nodePinnedRequest } from '../src/oblivious-fetch/node-transport.js';
import dgram from 'node:dgram';

// The real Node transport over real TLS sockets (wallet.md §7.9 GET /fetch).
// Two local servers stand in for "the public site" (127.0.0.1) and "an
// internal host" (127.0.0.2); the test CA is passed explicitly (never in the
// service). The test hostnames do not exist in DNS: every connection below
// uses only the address the fetcher checked.

const HOST = 'login.fetch-test.example';
let dir: string;
let ca: string;
let cert: string;
let key: string;

interface Site {
  server: https.Server;
  port: number;
  hits: { url: string; headers: Record<string, unknown>; servername: string | undefined }[];
}

function openssl(args: string[]): void {
  execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
}

async function startSite(host: string, handler: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void): Promise<Site> {
  const hits: Site['hits'] = [];
  const server = https.createServer({ cert, key }, (req, res) => {
    hits.push({ url: req.url ?? '', headers: { ...req.headers }, servername: (req.socket as import('node:tls').TLSSocket).servername || undefined });
    handler(req, res);
  });
  await new Promise<void>((r) => server.listen(0, host, r));
  return { server, port: (server.address() as AddressInfo).port, hits };
}

function realDeps(port: number, resolve: FetcherDeps['resolve'], withCa = true): FetcherDeps {
  return {
    resolve,
    request: (req) => nodePinnedRequest(req, { portOverride: port, ...(withCa ? { ca } : {}) }),
    runtimeSupported: () => true,
    log: () => undefined,
    now: () => Date.now(),
  };
}

const json = (body: unknown) => (_req: unknown, res: import('node:http').ServerResponse) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
};

let publicSite: Site;
let internalSite: Site;

beforeAll(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'ofetch-'));
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=oblivious-fetch-test-ca']);
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'site.key', '-out', 'site.csr', '-subj', `/CN=${HOST}`]);
  writeFileSync(path.join(dir, 'ext.cnf'), `subjectAltName=DNS:${HOST}\n`);
  openssl(['x509', '-req', '-in', 'site.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'site.pem', '-days', '1', '-extfile', 'ext.cnf']);
  ca = readFileSync(path.join(dir, 'ca.pem'), 'utf8');
  cert = readFileSync(path.join(dir, 'site.pem'), 'utf8');
  key = readFileSync(path.join(dir, 'site.key'), 'utf8');
  publicSite = await startSite('127.0.0.1', json({ site: 'public' }));
  internalSite = await startSite('127.0.0.2', json({ site: 'internal' }));
});

afterAll(async () => {
  await new Promise((r) => publicSite?.server.close(r));
  await new Promise((r) => internalSite?.server.close(r));
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('oblivious fetch, Node transport over real TLS', () => {
  it('fetches from the checked address with SNI and only the fixed headers', async () => {
    publicSite.hits.length = 0;
    const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(publicSite.port, async () => ['127.0.0.1']));
    const o = await f.fetch(`https://${HOST}/r/abc?x=1`);
    expect(o.ok && JSON.parse(new TextDecoder().decode(o.body))).toEqual({ site: 'public' });
    expect(publicSite.hits).toHaveLength(1);
    const hit = publicSite.hits[0]!;
    expect(hit.url).toBe('/r/abc?x=1');
    expect(hit.servername).toBe(HOST);
    expect(Object.keys(hit.headers).sort()).toEqual(['accept', 'connection', 'host', 'user-agent']);
    expect(hit.headers).toMatchObject({ accept: 'application/json', 'user-agent': 'membership-card-fetch/1', connection: 'close' });
    // Host is the hostname (with the test port, which the service never overrides: it always connects to 443).
    expect(hit.headers['host']).toBe(`${HOST}:${publicSite.port}`);
  });

  it('DNS rebinding: first answer 127.0.0.1, every later answer 127.0.0.2; only the first is ever connected to', async () => {
    publicSite.hits.length = 0;
    internalSite.hits.length = 0;
    let calls = 0;
    const resolve = async () => (calls++ === 0 ? ['127.0.0.1'] : ['127.0.0.2']);
    // Anything that re-resolved would get 127.0.0.2, the "internal" host.
    const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(publicSite.port, resolve));
    const o = await f.fetch(`https://${HOST}/r`);
    expect(o.ok).toBe(true);
    expect(calls).toBe(1);
    expect(publicSite.hits).toHaveLength(1);
    expect(internalSite.hits).toHaveLength(0);
  });

  it('the pinned lookup is the only lookup: a direct transport call to an unresolvable name still reaches the pinned address', async () => {
    internalSite.hits.length = 0;
    const res = await nodePinnedRequest(
      { hostname: HOST, address: '127.0.0.2', family: 4, port: 443, path: '/', headers: { accept: 'application/json' }, signal: new AbortController().signal },
      { portOverride: internalSite.port, ca }
    );
    for await (const _ of res.body) void _;
    expect(res.status).toBe(200);
    expect(internalSite.hits).toHaveLength(1);
  });

  it('verifies the certificate against the hostname: a name the certificate does not cover fails (FETCH_UPSTREAM_ERROR)', async () => {
    const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(publicSite.port, async () => ['127.0.0.1']));
    expect(await f.fetch('https://other.fetch-test.example/r')).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
  });

  it('refuses an untrusted certificate (no test CA): FETCH_UPSTREAM_ERROR', async () => {
    const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(publicSite.port, async () => ['127.0.0.1'], false));
    expect(await f.fetch(`https://${HOST}/r`)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
  });

  it('does not follow a redirect', async () => {
    const site = await startSite('127.0.0.1', (_req, res) => {
      res.writeHead(302, { location: `https://${HOST}/elsewhere` });
      res.end();
    });
    try {
      const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(site.port, async () => ['127.0.0.1']));
      expect(await f.fetch(`https://${HOST}/r`)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_STATUS', upstreamStatus: 302 });
      expect(site.hits.map((h) => h.url)).toEqual(['/r']);
    } finally {
      await new Promise((r) => site.server.close(r));
    }
  });

  it('stops reading a chunked body at 256 KiB and closes the connection', async () => {
    let closed = false;
    let written = 0;
    const site = await startSite('127.0.0.1', (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.on('close', () => {
        closed = true;
      });
      const chunk = Buffer.alloc(16 * 1024, 0x20);
      const pump = () => {
        while (!closed && written < 8 * 1024 * 1024) {
          written += chunk.length;
          if (!res.write(chunk)) return void res.once('drain', pump);
        }
        res.end();
      };
      pump();
    });
    try {
      const f = createObliviousFetcher({ perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true }, realDeps(site.port, async () => ['127.0.0.1']));
      expect(await f.fetch(`https://${HOST}/big`)).toMatchObject({ ok: false, code: 'FETCH_TOO_LARGE' });
      await new Promise((r) => setTimeout(r, 200));
      expect(closed).toBe(true);
      expect(written).toBeLessThan(8 * 1024 * 1024);
    } finally {
      await new Promise((r) => site.server.close(r));
    }
  });

  it('times out a site that never finishes, and aborts the socket', async () => {
    let closed = false;
    const site = await startSite('127.0.0.1', (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write('{');
      res.on('close', () => {
        closed = true;
      });
    });
    try {
      const f = createObliviousFetcher(
        { perHostPerMinute: 60, globalPerMinute: 600, allowPrivateForTests: true, timeoutMs: 300 },
        realDeps(site.port, async () => ['127.0.0.1'])
      );
      expect(await f.fetch(`https://${HOST}/slow`)).toMatchObject({ ok: false, code: 'FETCH_TIMEOUT' });
      await new Promise((r) => setTimeout(r, 100));
      expect(closed).toBe(true);
    } finally {
      site.server.closeAllConnections();
      await new Promise((r) => site.server.close(r));
    }
  });
});

// H1 (security review, 2026-12-15): the resolver is c-ares, asks A and AAAA
// explicitly, and is cancelled at the deadline. A local UDP server stands in
// for the DNS: one that never answers, and one that answers from a table.

interface DnsServer {
  socket: dgram.Socket;
  server: string;
  queries: { name: string; type: number }[];
}

function parseQuestion(msg: Buffer): { name: string; type: number; end: number } {
  const labels: string[] = [];
  let off = 12;
  while (msg[off] !== 0) {
    const len = msg[off]!;
    labels.push(msg.subarray(off + 1, off + 1 + len).toString('ascii'));
    off += len + 1;
  }
  off += 1;
  return { name: labels.join('.').toLowerCase(), type: msg.readUInt16BE(off), end: off + 4 };
}

/** `table`: name -> { 1: IPv4[], 28: IPv6 (as 16-byte hex)[] }; a name not in it is NXDOMAIN. `null` never answers. */
async function startDns(table: Record<string, { 1?: string[]; 28?: string[] }> | null): Promise<DnsServer> {
  const socket = dgram.createSocket('udp4');
  const queries: DnsServer['queries'] = [];
  socket.on('message', (msg, rinfo) => {
    const q = parseQuestion(msg);
    queries.push({ name: q.name, type: q.type });
    if (table === null) return;
    const entry = table[q.name];
    const answers = entry ? (entry[q.type as 1 | 28] ?? []) : [];
    const header = Buffer.alloc(12);
    msg.copy(header, 0, 0, 2);
    header.writeUInt16BE(0x8180 | (entry ? 0 : 3), 2); // response, RD+RA; rcode 3 = NXDOMAIN
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(answers.length, 6);
    const rrs = answers.map((a) => {
      const data = q.type === 1 ? Buffer.from(a.split('.').map(Number)) : Buffer.from(a, 'hex');
      const rr = Buffer.alloc(12);
      rr.writeUInt16BE(0xc00c, 0);
      rr.writeUInt16BE(q.type, 2);
      rr.writeUInt16BE(1, 4);
      rr.writeUInt32BE(60, 6);
      rr.writeUInt16BE(data.length, 10);
      return Buffer.concat([rr, data]);
    });
    socket.send(Buffer.concat([header, msg.subarray(12, q.end), ...rrs]), rinfo.port, rinfo.address);
  });
  await new Promise<void>((r) => socket.bind(0, '127.0.0.1', r));
  return { socket, server: `127.0.0.1:${socket.address().port}`, queries };
}

describe('oblivious fetch, Node resolver (c-ares, cancellable)', () => {
  let silent: DnsServer;
  let answering: DnsServer;
  beforeAll(async () => {
    silent = await startDns(null);
    answering = await startDns({
      'v4only.fetch-test.example': { 1: ['93.184.216.34'] },
      'dual.fetch-test.example': { 1: ['93.184.216.34'], 28: ['26062800022000010248189325c81946'] },
      'mixed.fetch-test.example': { 1: ['93.184.216.34', '10.0.0.1'] },
      'empty.fetch-test.example': {},
    });
  });
  afterAll(() => {
    silent?.socket.close();
    answering?.socket.close();
  });

  it('asks A and AAAA explicitly; a family with no records is empty, not a failure', async () => {
    const resolve = createNodeResolver({ servers: [answering.server] });
    expect(await resolve('v4only.fetch-test.example')).toEqual(['93.184.216.34']);
    expect(await resolve('dual.fetch-test.example')).toEqual(['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']);
    const types = answering.queries.filter((q) => q.name === 'v4only.fetch-test.example').map((q) => q.type).sort((a, b) => a - b);
    expect(types).toEqual([1, 28]);
  });

  it('refuses when both families are empty, and on NXDOMAIN', async () => {
    const resolve = createNodeResolver({ servers: [answering.server] });
    await expect(resolve('empty.fetch-test.example')).rejects.toThrow();
    await expect(resolve('nx.fetch-test.example')).rejects.toThrow();
  });

  it('through the fetcher: one refused address in the answer refuses the fetch', async () => {
    const f = createObliviousFetcher(
      { perHostPerMinute: 60, globalPerMinute: 600 },
      { ...realDeps(publicSite.port, createNodeResolver({ servers: [answering.server] })) }
    );
    expect(await f.fetch('https://mixed.fetch-test.example/r')).toMatchObject({ ok: false, code: 'FETCH_REFUSED_ADDRESS' });
    expect(await f.fetch('https://empty.fetch-test.example/r')).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
  });

  it('a never-answering server: aborting the signal cancels the queries at once (ECANCELLED), long before c-ares would time out', async () => {
    const resolve = createNodeResolver({ servers: [silent.server], timeoutMs: 20_000, tries: 1 });
    const ac = new AbortController();
    const started = Date.now();
    const p = resolve('hang.fetch-test.example', ac.signal);
    p.catch(() => undefined);
    await new Promise((r) => setTimeout(r, 100));
    expect(silent.queries.some((q) => q.name === 'hang.fetch-test.example')).toBe(true);
    ac.abort();
    await expect(p).rejects.toMatchObject({ code: 'ECANCELLED' });
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it('through the fetcher: a never-answering name is FETCH_TIMEOUT at the deadline and its resolver is cancelled', async () => {
    const cancel = vi.spyOn(dns.Resolver.prototype, 'cancel');
    try {
      const f = createObliviousFetcher(
        { perHostPerMinute: 60, globalPerMinute: 600, timeoutMs: 300 },
        realDeps(publicSite.port, createNodeResolver({ servers: [silent.server], timeoutMs: 20_000, tries: 1 }))
      );
      const started = Date.now();
      expect(await f.fetch('https://hang2.fetch-test.example/r')).toMatchObject({ ok: false, code: 'FETCH_TIMEOUT' });
      expect(Date.now() - started).toBeLessThan(2000);
      // Once by the deadline's abort (and once more on the way out).
      expect(cancel).toHaveBeenCalled();
    } finally {
      cancel.mockRestore();
    }
  });
});
