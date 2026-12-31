import { describe, it, expect, vi } from 'vitest';
import { submitSubCardRegistration, createPressSubCardRegistrar, type SubCardRegisterRequestWire } from '../../src/subcards/pressSubmission.js';
import type { ObliviousProtocolTransport, ObliviousDestination, RequestOptions, ObliviousResponse } from '../../src/providers/ObliviousProtocolTransport.js';

const jsonResponse = (status: number, body: unknown): ObliviousResponse => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) });
const PRESS_BASE_URL = 'https://press.example';
const request: SubCardRegisterRequestWire = {
  v: 1, kind: 'subcard-register', net: 'mcp-test-net', document: { v: 2, purpose: 'device' }, primary: { scid: 'QmHolder0001', version: 0 },
  sealed_keys: [{ press: 'press-1', sealed: { tag: 't', sealed: 's' } }], expires_at: '2026-12-31T12:05:00Z', sent_at: '2026-12-31T12:00:00Z', request_signature: 'sig-abc',
};
const certificate = { time: '2026-12-31T12:00:01Z', recertified: false };
const attestation = { as_of: '2026-12-31T12:00:01Z' };

describe('submitSubCardRegistration (the new route)', () => {
  it('POSTs the signed request, unchanged, to /v1/subcard/register through the destination-parameterized transport and returns the certificate', async () => {
    const calls: Array<{ destination: ObliviousDestination; options: RequestOptions }> = [];
    const transport: ObliviousProtocolTransport = {
      request: vi.fn(async (destination, options) => { calls.push({ destination, options }); return jsonResponse(200, { ok: true, certificate, attestation }); }),
    };
    const result = await submitSubCardRegistration(request, { transport, pressBaseUrl: PRESS_BASE_URL });
    expect(result).toEqual({ ok: true, certificate, attestation });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.destination).toEqual({ kind: 'press', baseUrl: PRESS_BASE_URL });
    expect(calls[0]!.options).toMatchObject({ method: 'POST', path: '/v1/subcard/register' });
    expect(JSON.parse(new TextDecoder().decode(calls[0]!.options.body))).toEqual(request);
  });

  it('a refusal is a structured code, with the status, and nothing is thrown', async () => {
    const transport: ObliviousProtocolTransport = { request: vi.fn(async () => jsonResponse(409, { ok: false, code: 'SUBCARD_EPOCH_MISMATCH' })) };
    expect(await submitSubCardRegistration(request, { transport, pressBaseUrl: PRESS_BASE_URL })).toEqual({ ok: false, code: 'SUBCARD_EPOCH_MISMATCH', status: 409 });
  });

  it('a press that cannot be reached, and a body that is not JSON, are codes too', async () => {
    const down: ObliviousProtocolTransport = { request: vi.fn(async () => { throw new Error('relay down'); }) };
    expect(await submitSubCardRegistration(request, { transport: down, pressBaseUrl: PRESS_BASE_URL })).toEqual({ ok: false, code: 'PRESS_UNREACHABLE', status: 0 });
    const junk: ObliviousProtocolTransport = { request: vi.fn(async () => ({ status: 502, headers: {}, body: new TextEncoder().encode('<html>') })) };
    expect(await submitSubCardRegistration(request, { transport: junk, pressBaseUrl: PRESS_BASE_URL })).toEqual({ ok: false, code: 'PRESS_ERROR', status: 502 });
  });

  it('a 200 without a certificate is not a registration', async () => {
    const transport: ObliviousProtocolTransport = { request: vi.fn(async () => jsonResponse(200, { ok: true })) };
    expect((await submitSubCardRegistration(request, { transport, pressBaseUrl: PRESS_BASE_URL })).ok).toBe(false);
  });
});

describe('createPressSubCardRegistrar', () => {
  it('adapts a success to { registered: true, certificate } and a refusal to { registered: false, code } without throwing', async () => {
    const ok: ObliviousProtocolTransport = { request: vi.fn(async () => jsonResponse(200, { ok: true, certificate, attestation })) };
    expect(await createPressSubCardRegistrar({ transport: ok, pressBaseUrl: PRESS_BASE_URL })(request)).toEqual({ registered: true, certificate });
    const bad: ObliviousProtocolTransport = { request: vi.fn(async () => jsonResponse(500, { ok: false, code: 'INTERNAL' })) };
    expect(await createPressSubCardRegistrar({ transport: bad, pressBaseUrl: PRESS_BASE_URL })(request)).toEqual({ registered: false, code: 'INTERNAL' });
  });
});
