// wallet_sdk.md §7a — wallet-side card login. Chain/trust checks are the
// verifier's (tested there); verifyServerCard is stubbed here, and everything
// else uses real crypto.
import { describe, it, expect, vi } from 'vitest';
import {
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44Verify,
  canonicalize,
  keccak256,
  cardIdFromScid,
  bytesToBase64Url,
  base64UrlToBytes,
  buildMessagePayload,
  signMessageEnvelope,
  type ObliviousProtocolTransport,
} from '@membership-card-protocol/app-sdk';
import { createDevSecureKeyProvider } from '@membership-card-protocol/app-sdk/testing';
import { checkDomainBindingSignature, requestHash, type CardVerifier, type AuthenticationRequest } from '@membership-card-protocol/verifier';
import {
  parseLoginHandoff,
  fetchAndValidateLoginRequest,
  createInMemoryPendingWalletLoginStore,
  startWalletInitiatedLogin,
  shouldSkipPrompt,
  buildLoginResponse,
  formPostFields,
  formRelayUrl,
  buildDecline,
  handleAuthConfirmation,
  authorizeServerCard,
  signDomainBindingAttestation,
  postDomainBinding,
  routerRegistrationUrl,
  signWalletRegistrationToken,
  resolveEffectiveServices,
  fetchLoginServiceMetadata,
  type ValidatedLoginRequest,
} from '../../src/login/index.js';
import { handleSubCardRequest } from '../../src/subcards/handleSubCardRequest.js';

const NOW = new Date('2026-11-09T12:00:00Z');
const ORIGIN = 'https://forum.example.org';
const kp = (b: number) => mlDsa44GenerateKeypair(new Uint8Array(32).fill(b));
const server = kp(0x81);
const service = kp(0x82);
const device = kp(0x83);
const b64 = (u: Uint8Array) => bytesToBase64Url(u);
const SERVICE_ADDR = keccak256(service.publicKey);
const SERVER_DID = 'forumServerDid01';
const SERVER_CARD = cardIdFromScid(SERVER_DID);
const SITES = [{ origin: ORIGIN, requester_did: SERVER_DID, requester_pubkey: b64(server.publicKey) }];
const USER_CARD = 'ab'.repeat(32);

function makeRequest(over: Partial<AuthenticationRequest & { requester_did: string }> = {}, signer = server): AuthenticationRequest {
  const unsigned = {
    dcql_query: { credentials: [{ id: 'm', format: 'mcard' as const, meta: { policies: [{ id: 'aa'.repeat(32), include_children: true }] } }] },
    expires_at: '2026-11-09T12:05:00Z',
    nonce: 'n'.repeat(43),
    purpose: 'Log in',
    requester_card: SERVER_CARD,
    requester_did: SERVER_DID,
    requester_pubkey: b64(server.publicKey),
    response_mode: 'form_post' as const,
    response_uri: `${ORIGIN}/login/cb`,
    state: 's'.repeat(22),
    statement: `Log in to ${ORIGIN}`,
    version: '2' as const,
    ...over,
  };
  const { request_signature: _x, ...toSign } = unsigned as unknown as AuthenticationRequest;
  return { ...toSign, request_signature: b64(mlDsa44Sign(signer.secretKey, canonicalize(toSign))) } as AuthenticationRequest;
}

function verifierStub(verdict: 'valid' | 'invalid' = 'valid', warnings: string[] = []): CardVerifier {
  return {
    verifyServerCard: vi.fn().mockResolvedValue(
      verdict === 'valid'
        ? { valid: true, server_card: SERVER_CARD, server_did: SERVER_DID, login_service_card: SERVICE_ADDR, login_service_card_pubkey: b64(service.publicKey), domain: 'example.org', login_service: {}, warnings }
        : { valid: false, code: 'LOGIN_ORIGIN_NOT_BOUND', reason: 'x' }
    ),
  } as unknown as CardVerifier;
}
/**
 * A wallet-service transport whose gateway answers `GET /fetch` (oblivious
 * fetch, wallet.md §7.9) with `serve(url)`: the site's status and JSON body.
 */
function siteTransport(serve: (url: string) => { status: number; body: unknown }): ObliviousProtocolTransport & { request: ReturnType<typeof vi.fn> } {
  const request = vi.fn(async (_dest: unknown, opts: { method: string; path: string; body?: Uint8Array }) => {
    expect(opts.method).toBe('GET');
    expect(opts.path).toBe('/fetch');
    const { url } = JSON.parse(new TextDecoder().decode(opts.body)) as { url: string };
    const site = serve(url);
    const answer =
      site.status === 200
        ? { status: 200, content_type: 'application/json', body: b64(new TextEncoder().encode(JSON.stringify(site.body))) }
        : { error: 'FETCH_UPSTREAM_STATUS', upstream_status: site.status };
    return { status: site.status === 200 ? 200 : 502, headers: {}, body: new TextEncoder().encode(JSON.stringify(answer)) };
  });
  return { request } as never;
}
const fetchJson = (body: unknown, status = 200) => siteTransport(() => ({ status, body }));

async function validated(over: Partial<AuthenticationRequest & { requester_did: string }> = {}, warnings: string[] = []): Promise<ValidatedLoginRequest> {
  const r = await fetchAndValidateLoginRequest({ loginSites: SITES, handoff: { requestUri: `${ORIGIN}/r/1`, via: 'router' }, verifier: verifierStub('valid', warnings), transport: fetchJson(makeRequest(over)), now: NOW });
  if (!r.valid) throw new Error(r.code);
  return r;
}

describe('§7a.1 parseLoginHandoff', () => {
  it('reads the router fragment, a deep link, and a scanned QR', () => {
    expect(parseLoginHandoff({ url: `https://wallet.example.net/login#request_uri=${encodeURIComponent(`${ORIGIN}/r/1`)}` })).toEqual({ requestUri: `${ORIGIN}/r/1`, via: 'router' });
    expect(parseLoginHandoff({ url: `mcard://auth?r=${encodeURIComponent(`${ORIGIN}/r/1`)}` })).toEqual({ requestUri: `${ORIGIN}/r/1`, via: 'deeplink' });
    expect(parseLoginHandoff({ url: `mcard://auth?r=${encodeURIComponent(`${ORIGIN}/r/1`)}`, scanned: true })).toMatchObject({ via: 'qr' });
  });
  it('dns_resolution §AC: mcard://auth is an action link, never a CID or domain; other forms are rejected', () => {
    expect(parseLoginHandoff({ url: 'mcard://bafyrei123/x' })).toEqual({ error: 'LOGIN_REQUEST_MALFORMED' });
    expect(parseLoginHandoff({ url: 'mcard://auth?r=http%3A%2F%2Fx.org' })).toEqual({ error: 'LOGIN_REQUEST_MALFORMED' });
  });
});

describe('§7a.2 fetchAndValidateLoginRequest (card_login.md steps 10–16)', () => {
  const run = (body: unknown, verifier = verifierStub(), status = 200) =>
    fetchAndValidateLoginRequest({ loginSites: SITES, handoff: { requestUri: `${ORIGIN}/r/1`, via: 'router' }, verifier, transport: fetchJson(body, status), now: NOW });

  it('an origin with no list entry is rejected, and the list is asked for the request origin', async () => {
    const provider = vi.fn(async () => []);
    const r = await fetchAndValidateLoginRequest({ handoff: { requestUri: `${ORIGIN}/r/1`, via: 'router' }, loginSites: provider, verifier: verifierStub(), transport: fetchJson(makeRequest()), now: NOW });
    expect(r).toMatchObject({ valid: false, code: 'LOGIN_REQUESTER_BINDING_MISMATCH' });
    expect(provider).toHaveBeenCalledWith(ORIGIN);
  });
  it('an entry listed for another origin does not cover this one', async () => {
    const r = await fetchAndValidateLoginRequest({ handoff: { requestUri: `${ORIGIN}/r/1`, via: 'router' }, loginSites: [{ ...SITES[0]!, origin: 'https://evil.example.org' }], verifier: verifierStub(), transport: fetchJson(makeRequest()), now: NOW });
    expect(r).toMatchObject({ valid: false, code: 'LOGIN_REQUESTER_BINDING_MISMATCH' });
  });
  it('the signature is checked against the listed key', async () => {
    const r = await fetchAndValidateLoginRequest({ handoff: { requestUri: `${ORIGIN}/r/1`, via: 'router' }, loginSites: SITES, verifier: verifierStub(), transport: fetchJson(makeRequest({}, service)), now: NOW });
    expect(r).toMatchObject({ valid: false, code: 'LOGIN_REQUEST_SIGNATURE_INVALID' });
  });
  it('the verifier is given the DID identifier and the list entries, so its server card id is the DID-based one', async () => {
    const verifier = verifierStub();
    await run(makeRequest(), verifier);
    expect(verifier.verifyServerCard).toHaveBeenCalledWith(b64(server.publicKey), expect.objectContaining({ origin: ORIGIN, serverDid: SERVER_DID, loginSites: SITES }));
  });
  it('an unused optional requester_staple is accepted and ignored (reserved for a later option)', async () => {
    expect(await run(makeRequest({ requester_staple: 'reserved' } as never))).toMatchObject({ valid: true });
  });
  it('valid request → valid with origin, hash, and the login service card', async () => {
    const request = makeRequest();
    const r = await run(request);
    expect(r).toMatchObject({ valid: true, origin: ORIGIN, requestHash: requestHash(request) });
  });
  it.each([
    ['non-200 → LOGIN_REQUEST_UNAVAILABLE', () => run({}, verifierStub(), 410), 'LOGIN_REQUEST_UNAVAILABLE'],
    ['card_login §AC: unknown version → LOGIN_REQUEST_MALFORMED', () => run(makeRequest({ version: '1' as never })), 'LOGIN_REQUEST_MALFORMED'],
    ['card_login §AC: two credentials → LOGIN_REQUEST_MALFORMED', () => run(makeRequest({ dcql_query: { credentials: [makeRequest().dcql_query.credentials[0]!, makeRequest().dcql_query.credentials[0]!] } })), 'LOGIN_REQUEST_MALFORMED'],
    ['http response_uri → LOGIN_REQUEST_MALFORMED', () => run(makeRequest({ response_uri: 'http://forum.example.org/cb' })), 'LOGIN_REQUEST_MALFORMED'],
    ['card_login §AC: expired → LOGIN_REQUEST_EXPIRED', () => run(makeRequest({ expires_at: '2026-11-09T11:59:00Z' })), 'LOGIN_REQUEST_EXPIRED'],
    ['expires too far ahead → LOGIN_REQUEST_EXPIRED', () => run(makeRequest({ expires_at: '2026-11-09T13:00:00Z' })), 'LOGIN_REQUEST_EXPIRED'],
    ['requester_card is not the card id of requester_did → LOGIN_REQUESTER_BINDING_MISMATCH', () => run(makeRequest({ requester_card: 'ff'.repeat(32) })), 'LOGIN_REQUESTER_BINDING_MISMATCH'],
    ['the old rule (keccak256 of the key) no longer binds → LOGIN_REQUESTER_BINDING_MISMATCH', () => run(makeRequest({ requester_card: keccak256(server.publicKey) })), 'LOGIN_REQUESTER_BINDING_MISMATCH'],
    ['requester_did missing → LOGIN_REQUEST_MALFORMED', () => run(((): unknown => { const { requester_did: _d, ...rest } = makeRequest(); return rest; })()), 'LOGIN_REQUEST_MALFORMED'],
    ['requester_did not a DID identifier → LOGIN_REQUESTER_BINDING_MISMATCH', () => run(makeRequest({ requester_did: 'did:web:x', requester_card: SERVER_CARD })), 'LOGIN_REQUESTER_BINDING_MISMATCH'],
    ['a DID that is not on the list for this origin → LOGIN_REQUESTER_BINDING_MISMATCH', () => run(makeRequest({ requester_did: 'otherDid', requester_card: cardIdFromScid('otherDid') })), 'LOGIN_REQUESTER_BINDING_MISMATCH'],
    ['a key that is not the listed key → LOGIN_REQUESTER_BINDING_MISMATCH', () => run(makeRequest({ requester_pubkey: b64(service.publicKey) }, service)), 'LOGIN_REQUESTER_BINDING_MISMATCH'],
    ['card_login §AC: bad signature → LOGIN_REQUEST_SIGNATURE_INVALID', () => run({ ...makeRequest(), purpose: 'changed' }), 'LOGIN_REQUEST_SIGNATURE_INVALID'],
    ['server card rejected by the verifier → its code', () => run(makeRequest(), verifierStub('invalid')), 'LOGIN_ORIGIN_NOT_BOUND'],
  ])('%s', async (_label, call, code) => {
    expect(await call()).toMatchObject({ valid: false, code });
  });
});

describe('login-site fetches go through oblivious fetch (card_login.md step 10, §Service Discovery; 2026-12-15)', () => {
  const handoff = { requestUri: `${ORIGIN}/r/1`, via: 'router' as const };

  it('step 10 asks the wallet service gateway for GET /fetch { url: request_uri }, and nothing goes to the site', async () => {
    const t = fetchJson(makeRequest());
    const siteFetch = vi.fn();
    const r = await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), transport: t, now: NOW });
    expect(r.valid).toBe(true);
    expect(t.request).toHaveBeenCalledTimes(1);
    expect(t.request.mock.calls[0]![0]).toEqual({ kind: 'wallet_service' });
    expect(JSON.parse(new TextDecoder().decode((t.request.mock.calls[0]![1] as { body: Uint8Array }).body))).toEqual({ url: `${ORIGIN}/r/1` });
    expect(siteFetch).not.toHaveBeenCalled();
  });

  it.each(['FETCH_REFUSED_ADDRESS', 'FETCH_TIMEOUT', 'FETCH_TOO_LARGE', 'FETCH_RATE_LIMITED', 'FETCH_REFUSED_CONTENT_TYPE', 'FETCH_UNAVAILABLE'])(
    'a gateway refusal %s → LOGIN_REQUEST_UNAVAILABLE',
    async (code) => {
      const transport = { request: vi.fn(async () => ({ status: 502, headers: {}, body: new TextEncoder().encode(JSON.stringify({ error: code })) })) } as ObliviousProtocolTransport;
      expect(await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), transport, now: NOW })).toMatchObject({ valid: false, code: 'LOGIN_REQUEST_UNAVAILABLE', reason: code });
    }
  );

  it('a JSON body that is not an object → LOGIN_REQUEST_MALFORMED; a non-JSON body → LOGIN_REQUEST_UNAVAILABLE', async () => {
    expect(await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), transport: fetchJson(null), now: NOW })).toMatchObject({ code: 'LOGIN_REQUEST_MALFORMED' });
    const notJson = { request: vi.fn(async () => ({ status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ status: 200, content_type: 'application/json', body: b64(new TextEncoder().encode('<html>')) })) })) } as ObliviousProtocolTransport;
    expect(await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), transport: notJson, now: NOW })).toMatchObject({ code: 'LOGIN_REQUEST_UNAVAILABLE' });
  });

  it('bypass: true with fetch reads the site directly (tests only), with no credentials', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify(makeRequest()), { status: 200, headers: { 'content-type': 'application/json' } }));
    const r = await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), bypass: true, fetch: f as unknown as typeof fetch, now: NOW });
    expect(r.valid).toBe(true);
    expect(f).toHaveBeenCalledWith(`${ORIGIN}/r/1`, { method: 'GET', credentials: 'omit', headers: { accept: 'application/json' } });
    const gone = vi.fn(async () => new Response('gone', { status: 410 }));
    expect(await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), bypass: true, fetch: gone as unknown as typeof fetch, now: NOW })).toMatchObject({ code: 'LOGIN_REQUEST_UNAVAILABLE' });
  });

  it('without a transport (and without bypass) it refuses to fetch at all', async () => {
    await expect(fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), fetch: vi.fn() } as never)).rejects.toThrow(/oblivious transport/);
    await expect(fetchLoginServiceMetadata({ loginSites: SITES, origin: ORIGIN, verifier: verifierStub() } as never)).rejects.toThrow(/oblivious transport/);
  });

  it('discovery: a gateway refusal means the service is unavailable (null)', async () => {
    const transport = { request: vi.fn(async () => ({ status: 403, headers: {}, body: new TextEncoder().encode(JSON.stringify({ error: 'FETCH_REFUSED_ADDRESS' })) })) } as ObliviousProtocolTransport;
    expect(await fetchLoginServiceMetadata({ loginSites: SITES, origin: ORIGIN, verifier: verifierStub(), transport, now: NOW })).toBeNull();
  });

  it('runs without touching Buffer', async () => {
    const t = fetchJson(makeRequest());
    // Deleting the global across awaits also breaks Vitest's worker IPC (it
    // decodes with Buffer). Instead Buffer throws when reached from SDK code.
    const NodeBuffer = globalThis.Buffer;
    const SDK_CODE = /[\\/](wallet-sdk[\\/]packages[\\/]wallet-sdk|app-sdk[\\/]packages[\\/]app-sdk)[\\/](src|dist)[\\/]/;
    const touched: string[] = [];
    const guard = (): void => {
      const stack = new Error().stack ?? '';
      if (SDK_CODE.test(stack)) {
        touched.push(stack);
        throw new ReferenceError('Buffer is not defined');
      }
    };
    globalThis.Buffer = new Proxy(NodeBuffer, {
      get(target, prop, receiver) { guard(); return Reflect.get(target, prop, receiver); },
      apply(target, thisArg, args) { guard(); return Reflect.apply(target as unknown as (...a: unknown[]) => unknown, thisArg, args); },
      construct(target, args, newTarget) { guard(); return Reflect.construct(target as unknown as new (...a: unknown[]) => object, args, newTarget); },
    });
    try {
      expect((await fetchAndValidateLoginRequest({ loginSites: SITES, handoff, verifier: verifierStub(), transport: t, now: NOW })).valid).toBe(true);
    } finally {
      globalThis.Buffer = NodeBuffer;
    }
    expect(touched).toEqual([]);
  });
});

describe('§7a.3 wallet-initiated shortcut (card_login.md step 18)', () => {
  async function scenario(opts: { warnings?: string[]; matches?: number; originOverride?: string; expire?: boolean; reuse?: boolean } = {}) {
    const store = createInMemoryPendingWalletLoginStore();
    const { walletNonce, openUrl } = await startWalletInitiatedLogin({ startUrl: `${opts.originOverride ?? ORIGIN}/login/start`, store, walletAppCard: 'wallet-card', now: NOW });
    expect(new URL(openUrl).searchParams.get('wallet_nonce')).toBe(walletNonce);
    const v = await validated({ wallet_nonce: walletNonce }, opts.warnings ?? []);
    const matches = Array.from({ length: opts.matches ?? 1 }, (_, i) => ({ card: `card${i}` }));
    const at = opts.expire ? new Date('2026-11-09T12:03:00Z') : NOW;
    if (opts.reuse) await shouldSkipPrompt({ validated: v, matches, store, now: at });
    return shouldSkipPrompt({ validated: v, matches, store, now: at });
  }
  it('card_login §AC: matching pending login, no warnings, one card → no prompt', async () => {
    expect(await scenario()).toEqual({ skip: true, card: 'card0' });
  });
  it.each([
    ['a warning', { warnings: ['LOGIN_WARN_SERVICE_NEGATIVE'] }],
    ['two matching cards', { matches: 2 }],
    ['a different origin', { originOverride: 'https://other.example.org' }],
    ['an expired pending login', { expire: true }],
    ['a pending login already used', { reuse: true }],
  ])('card_login §AC: prompt shown with %s', async (_l, opts) => {
    expect(await scenario(opts)).toEqual({ skip: false });
  });
});

describe('§7a.4 buildLoginResponse / form_post / decline', () => {
  const signer = { publicKey: device.publicKey, sign: (m: Uint8Array) => mlDsa44Sign(device.secretKey, m) };
  it('builds the v2 auth_response addressed to the login service card and signed by the device sub-card', async () => {
    const v = await validated();
    const { response, envelope } = await buildLoginResponse({ validated: v, presentedCard: USER_CARD, signer, protocolVersion: '0.1', now: NOW });
    expect(envelope.payload).toMatchObject({
      type: 'auth_response', recipients: [SERVICE_ADDR], senders: [USER_CARD],
      content: { audience: ORIGIN, nonce: v.request.nonce, request_hash: v.requestHash, state: v.request.state, statement: v.request.statement },
    });
    expect(mlDsa44Verify(device.publicKey, canonicalize(envelope.payload), base64UrlToBytes(envelope.signatures[0]!.signature))).toBe(true);
    const post = formPostFields(v.request, response);
    expect(post.action).toBe(`${ORIGIN}/login/cb`);
    expect(JSON.parse(new TextDecoder().decode(base64UrlToBytes(post.fields.auth_response!)))).toEqual(envelope);
    expect(new URL(formRelayUrl('https://wallet.example.net/relay', post)).hash).toContain('auth_response=');
  });
  it('declines: form_post posts error=access_denied; mcard_message signs an error message', async () => {
    expect(await buildDecline({ validated: await validated() })).toMatchObject({ mode: 'form_post', fields: { error: 'access_denied' } });
    const d = await buildDecline({ validated: await validated({ response_mode: 'mcard_message' }), presentedCard: USER_CARD, signer, protocolVersion: '0.1' });
    expect(d).toMatchObject({ mode: 'mcard_message', envelope: { payload: { type: 'error', content: { code: 'access_denied' } } } });
  });
});

describe('§7a.5 handleAuthConfirmation (card_login.md step 25)', () => {
  async function confirmation(v: ValidatedLoginRequest, over: { code?: string; inReplyTo?: string; hash?: string; signer?: ReturnType<typeof kp> } = {}) {
    const payload = buildMessagePayload({
      type: 'auth_confirmation',
      content: { code: over.code ?? 'ABCD2345', expires_at: '2026-11-09T12:05:00Z', request_hash: over.hash ?? v.requestHash },
      recipients: [USER_CARD], senders: [SERVICE_ADDR], protocolVersion: '0.1', inReplyTo: over.inReplyTo ?? 'resp-1',
    });
    const s = over.signer ?? server;
    return signMessageEnvelope(payload, [{ publicKey: s.publicKey, sign: (m) => mlDsa44Sign(s.secretKey, m) }]);
  }
  it('same device → open response_uri?code=; QR → show the code', async () => {
    const v = await validated({ response_mode: 'mcard_message' });
    const env = await confirmation(v);
    expect(handleAuthConfirmation({ envelope: env, sentResponseId: 'resp-1', validated: v, via: 'router', now: NOW })).toEqual({ ok: true, action: 'open', url: `${ORIGIN}/login/cb?code=ABCD2345` });
    expect(handleAuthConfirmation({ envelope: env, sentResponseId: 'resp-1', validated: v, via: 'qr', now: NOW })).toMatchObject({ ok: true, action: 'show', code: 'ABCD2345', origin: ORIGIN });
  });
  it.each([
    ['not our reply', { inReplyTo: 'other' }],
    ['different request', { hash: 'x' }],
    ['signed by someone else', { signer: device }],
    ['malformed code', { code: 'abc' }],
  ])('LOGIN_CONFIRMATION_INVALID: %s', async (_l, over) => {
    const v = await validated({ response_mode: 'mcard_message' });
    expect(handleAuthConfirmation({ envelope: await confirmation(v, over), sentResponseId: 'resp-1', validated: v, via: 'router', now: NOW })).toMatchObject({ ok: false, code: 'LOGIN_CONFIRMATION_INVALID' });
  });
});

describe('§7a.6 authorizeServerCard / §6.1 scope rule', () => {
  const unsigned = () => ({
    holder_primary_card: SERVICE_ADDR, holder_primary_card_pubkey: b64(service.publicKey),
    app_card: SERVICE_ADDR, app_card_pubkey: b64(service.publicKey),
    capabilities: ['auth_request', 'auth_confirmation', 'error'], recipient_pubkey: b64(server.publicKey),
    issued_at: NOW.toISOString(), attestation_level: 'S1' as const,
  });
  it('signs as app and holder with the login service card key, registers, and posts code 510', async () => {
    const registerSubCard = vi.fn().mockResolvedValue({ registered: true });
    const post = vi.fn().mockResolvedValue({});
    const r = await authorizeServerCard({ unsignedDocument: unsigned(), loginServiceCardSecretKey: service.secretKey, registerSubCard, postActiveSubcardAddition: post });
    expect(r.registered).toBe(true);
    if (!r.registered) return;
    const { app_signature, holder_signature, ...fields } = r.document;
    expect(mlDsa44Verify(service.publicKey, canonicalize(fields), base64UrlToBytes(app_signature))).toBe(true);
    expect(mlDsa44Verify(service.publicKey, canonicalize({ ...fields, app_signature }), base64UrlToBytes(holder_signature))).toBe(true);
    expect(post).toHaveBeenCalledWith(b64(server.publicKey));
  });
  it('refuses a document whose app_card is not its holder, or that is not S1', async () => {
    const reg = vi.fn();
    expect(await authorizeServerCard({ unsignedDocument: { ...unsigned(), holder_primary_card: 'ee'.repeat(32) }, loginServiceCardSecretKey: service.secretKey, registerSubCard: reg, postActiveSubcardAddition: vi.fn() })).toMatchObject({ registered: false, code: 'LOGIN_SERVICE_SCOPE' });
    expect(await authorizeServerCard({ unsignedDocument: { ...unsigned(), attestation_level: 'T2' as never }, loginServiceCardSecretKey: service.secretKey, registerSubCard: reg, postActiveSubcardAddition: vi.fn() })).toMatchObject({ registered: false });
    expect(reg).not.toHaveBeenCalled();
  });
  it('subcards §AC: the wallet refuses a login service card as app for a third-party sub-card request', async () => {
    const holder = kp(0x84);
    const doc = {
      holder_primary_card: keccak256(holder.publicKey), holder_primary_card_pubkey: b64(holder.publicKey),
      app_card: SERVICE_ADDR, app_card_pubkey: b64(service.publicKey),
      capabilities: ['text'], recipient_pubkey: b64(device.publicKey), issued_at: NOW.toISOString(), attestation_level: 'T2' as const,
    };
    const request = { ...doc, app_signature: b64(mlDsa44Sign(service.secretKey, canonicalize(doc))) };
    const cardVerifier = { verifyCard: vi.fn().mockResolvedValue({ chain_reaches_trusted_root: true, is_currently_valid: true, chain_card_addresses: [SERVICE_ADDR, 'b2'.repeat(32), 'a1'.repeat(32)] }) } as unknown as CardVerifier;
    expect(await handleSubCardRequest({ cardVerifier, request, loginServiceCertificationRoot: 'b2'.repeat(32) })).toMatchObject({ valid: false, code: 'LOGIN_SERVICE_SCOPE' });
    expect(await handleSubCardRequest({ cardVerifier, request })).toMatchObject({ valid: true });
  });
});

describe('domain binding and router registration', () => {
  it('signDomainBindingAttestation produces a binding the verifier accepts; postDomainBinding posts code 520', async () => {
    const admin = kp(0x85);
    const binding = signDomainBindingAttestation({ domain: 'Example.org.', adminCardSecretKey: admin.secretKey, adminCardPublicKey: b64(admin.publicKey), loginServiceCardPublicKey: b64(service.publicKey), issuedAt: NOW.toISOString() });
    expect(binding.domain).toBe('example.org');
    expect(checkDomainBindingSignature(binding, SERVICE_ADDR)).toMatchObject({ ok: true });
    const request = vi.fn().mockResolvedValue({ status: 200, body: new TextEncoder().encode(JSON.stringify({ log_entry_cid: 'c', new_log_head_cid: 'c' })) });
    await postDomainBinding({ transport: { request } as never, pressBaseUrl: 'https://press', binding, loginServiceCardSecretKey: service.secretKey, loginServiceCardPublicKey: b64(service.publicKey) });
    const body = JSON.parse(new TextDecoder().decode(request.mock.calls[0]![1].body));
    expect(body.update_intent).toMatchObject({ code: 520, target_card: SERVICE_ADDR, updater_card: SERVICE_ADDR, field_updates: [{ field: 'domain_binding', value: binding }] });
    expect(mlDsa44Verify(service.publicKey, canonicalize(body.update_intent), base64UrlToBytes(body.intent_signature.signature))).toBe(true);
  });
  it('routerRegistrationUrl carries a signed token in the fragment', async () => {
    const keyProvider = createDevSecureKeyProvider();
    const pk = await keyProvider.generateKey('wallet');
    const token = await signWalletRegistrationToken({ token: { app_card: keccak256(pk), app_card_pubkey: b64(pk), expires_at: '2027-01-01T00:00:00Z', handler_url: 'https://wallet.example.net/login', issued_at: NOW.toISOString(), name: 'W', router_origin: 'https://router.example.com' }, appCardKeyId: 'wallet', keyProvider });
    const url = new URL(routerRegistrationUrl({ routerOrigin: 'https://router.example.com', token, next: 'https://issuer.example.org/done' }));
    expect(url.pathname).toBe('/register');
    const params = new URLSearchParams(url.hash.slice(1));
    const decoded = JSON.parse(new TextDecoder().decode(base64UrlToBytes(params.get('token')!)));
    expect(decoded).toEqual(token);
    expect(mlDsa44Verify(pk, canonicalize(decoded.token), base64UrlToBytes(decoded.signature))).toBe(true);
    expect(params.get('next')).toBe('https://issuer.example.org/done');
  });
});

describe('§7a.8 resolveEffectiveServices', () => {
  it('keeps only listed services whose signed metadata is valid and accepts the card', async () => {
    const policyKp = kp(0x86);
    const policyAddr = keccak256(policyKp.publicKey);
    const snapshot = { recipient_pubkey: b64(policyKp.publicKey), ancestry_pubkeys: [], preferred_services: [
      { origin: ORIGIN, name: 'Forum (from policy)' },
      { origin: 'https://other.example.org', name: 'Other' },
    ] };
    const chain = {
      rpc: { getCardEntry: vi.fn().mockResolvedValue(null) } as never,
      ipfs: { fetch: vi.fn().mockResolvedValue(new TextEncoder().encode(JSON.stringify(snapshot))) },
    };
    const metaBody = (accepts: string) => ({
      accepts: [{ id: accepts, include_children: true }], name: 'Site name', origin: ORIGIN, response_modes: ['form_post'],
      server_card: SERVER_CARD, server_card_pubkey: b64(server.publicKey), start_url: `${ORIGIN}/start`, updated_at: NOW.toISOString(), version: '1',
    });
    const signed = (body: object) => ({ metadata: body, signature: b64(mlDsa44Sign(server.secretKey, canonicalize(body))) });
    const transport = siteTransport((url) =>
      url.startsWith(ORIGIN) ? { status: 200, body: signed(metaBody(policyAddr)) } : { status: 200, body: signed({ ...metaBody(policyAddr), origin: 'https://other.example.org' }) }
    );
    const services = await resolveEffectiveServices({ loginSites: SITES, cardFields: { policy_id: 'bafypolicy' }, chain, verifier: verifierStub(), transport, now: NOW });
    // Discovery went through oblivious fetch, for each listed origin's well-known document.
    expect(transport.request.mock.calls.map((c) => JSON.parse(new TextDecoder().decode((c[1] as { body: Uint8Array }).body)).url)).toEqual([
      `${ORIGIN}/.well-known/membership-login`,
      'https://other.example.org/.well-known/membership-login',
    ]);
    // The second service's metadata names a start_url on another origin, so it is dropped.
    expect(services.map((s) => s.name)).toEqual(['Forum (from policy)']);
  });
});

describe('§7a.8 metadata is bound to the login-site list', () => {
  const body = (over: object = {}) => ({
    accepts: [], name: 'Site', origin: ORIGIN, response_modes: ['form_post'],
    server_card: SERVER_CARD, server_card_pubkey: b64(server.publicKey), start_url: `${ORIGIN}/start`, updated_at: NOW.toISOString(), version: '1', ...over,
  });
  const signedBy = (b: object, k = server) => ({ metadata: b, signature: b64(mlDsa44Sign(k.secretKey, canonicalize(b))) });
  const fetchMeta = (doc: unknown, sites: typeof SITES | []) =>
    fetchLoginServiceMetadata({ loginSites: sites, origin: ORIGIN, verifier: verifierStub(), transport: fetchJson(doc), now: NOW });
  it('accepts metadata whose key is the listed key and whose server_card is the card id of the listed DID', async () => {
    expect(await fetchMeta(signedBy(body()), SITES)).not.toBeNull();
  });
  it('rejects a card id that is not the card id of the listed DID (the old keccak256(key) id no longer binds)', async () => {
    expect(await fetchMeta(signedBy(body({ server_card: keccak256(server.publicKey) })), SITES)).toBeNull();
  });
  it('rejects an unlisted origin, and a key that is not the listed key', async () => {
    expect(await fetchMeta(signedBy(body()), [])).toBeNull();
    expect(await fetchMeta(signedBy(body({ server_card_pubkey: b64(service.publicKey) }), service), SITES)).toBeNull();
  });
});

describe('§7a.8 discovery hardening (security review 2026-12-15)', () => {
  it.each([
    'https://forum.example.org/x',
    'https://forum.example.org/?q=1',
    'https://forum.example.org#f',
    'https://user@forum.example.org',
    'http://forum.example.org',
    'https://forum.example.org/',
    'not an origin',
  ])('refuses a non-origin %j before any fetch: only https://<origin>/.well-known/membership-login is ever asked for', async (origin) => {
    const transport = { request: vi.fn() } as unknown as ObliviousProtocolTransport;
    expect(await fetchLoginServiceMetadata({ loginSites: SITES, origin, verifier: verifierStub(), transport, now: NOW })).toBeNull();
    expect((transport.request as ReturnType<typeof vi.fn>)).not.toHaveBeenCalled();
  });

  it('pauses a random 0-250 ms between discovery fetches (none before the first), and can be turned off', async () => {
    const origins = ['https://a.example.org', 'https://b.example.org', 'https://c.example.org'];
    const snapshot = { recipient_pubkey: b64(kp(0x87).publicKey), ancestry_pubkeys: [], preferred_services: origins.map((o) => ({ origin: o, name: o })) };
    const chain = () => ({
      rpc: { getCardEntry: vi.fn().mockResolvedValue(null) } as never,
      ipfs: { fetch: vi.fn().mockResolvedValue(new TextEncoder().encode(JSON.stringify(snapshot))) },
    });
    const timeout = vi.spyOn(globalThis, 'setTimeout');
    const random = vi.spyOn(Math, 'random').mockReturnValue(0.999);
    try {
      const transport = siteTransport(() => ({ status: 404, body: {} }));
      await resolveEffectiveServices({ loginSites: SITES, cardFields: { policy_id: 'bafypolicy' }, chain: chain(), verifier: verifierStub(), transport, now: NOW });
      expect(transport.request).toHaveBeenCalledTimes(3);
      const pauses = timeout.mock.calls.map((c) => c[1]).filter((ms) => typeof ms === 'number' && ms > 0);
      expect(pauses).toEqual([250, 250]);

      timeout.mockClear();
      const t2 = siteTransport(() => ({ status: 404, body: {} }));
      await resolveEffectiveServices({ loginSites: SITES, cardFields: { policy_id: 'bafypolicy' }, chain: chain(), verifier: verifierStub(), transport: t2, now: NOW, discoveryJitterMs: 0 });
      expect(t2.request).toHaveBeenCalledTimes(3);
      expect(timeout.mock.calls.filter((c) => typeof c[1] === 'number' && c[1] > 0)).toEqual([]);
    } finally {
      random.mockRestore();
      timeout.mockRestore();
    }
  });
});

describe('offer acceptance → login router registration (card_login.md §Router Registration)', () => {
  it('returns a registration URL forwarding to next, unless already registered', async () => {
    const { registrationField } = await import('../../src/offers/loginRouterHook.js');
    const token = { token: { app_card: 'w', app_card_pubkey: 'pk', expires_at: '2027-01-01T00:00:00Z', handler_url: 'https://wallet.example.net/login', issued_at: NOW.toISOString(), name: 'W', router_origin: 'https://router.example.com', version: '1' as const }, signature: 'sig' };
    const r = registrationField({ routerOrigin: 'https://router.example.com', token, next: 'https://issuer.example.org/welcome' });
    expect(new URL(r.routerRegistrationUrl!).pathname).toBe('/register');
    expect(new URLSearchParams(new URL(r.routerRegistrationUrl!).hash.slice(1)).get('next')).toBe('https://issuer.example.org/welcome');
    expect(registrationField({ routerOrigin: 'https://router.example.com', token, alreadyRegistered: true })).toEqual({});
    expect(registrationField(undefined)).toEqual({});
  });
});
