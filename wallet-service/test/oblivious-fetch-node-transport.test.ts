import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createObliviousFetcher, type FetcherDeps } from '../src/oblivious-fetch/fetcher.js';
import { nodePinnedRequest } from '../src/oblivious-fetch/node-transport.js';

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
