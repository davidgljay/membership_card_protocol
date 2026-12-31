// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { checkDeletionOrder, checkEnvelopeDeletion } from '../src/deletion.js';
import { randomBytes } from '../src/bytes.js';
import { buildV0, cast, contentOf } from './world.js';
import type { ContentPart } from '../src/version.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const c = cast(), content = buildV0(c, randomBytes(32)).content;
const withNote = (author: string): ContentPart => ({ ...content, notes: [{ id: 'n1', author, text: 'negative note' }] });
const base = { holderCard: c.holder.card, version: 1, latestVersion: 3, frozen: false };

describe('test 113 and 104: who may delete a version', () => {
  it('holder deletes own content; refused when a field or note was written by another card; the issuer can', () => {
    expect(() => checkDeletionOrder({ ...base, requester: 'holder', content })).not.toThrow();
    expect(code(() => checkDeletionOrder({ ...base, requester: 'holder', content: withNote(c.issuer.card) }))).toBe('DELETION_NOT_ALLOWED');
    expect(() => checkDeletionOrder({ ...base, requester: 'issuer', content: withNote(c.issuer.card) })).not.toThrow();
    expect(code(() => checkDeletionOrder({ ...base, requester: 'holder', content: { ...content, authors: { name: c.issuer.card } } }))).toBe('DELETION_NOT_ALLOWED');
  });
  it('the latest version is never deletable, by anyone (DELETION_LATEST_VERSION)', () => {
    for (const requester of ['holder', 'issuer', 'named_party'] as const) expect(code(() => checkDeletionOrder({ ...base, requester, content, version: 3 }))).toBe('DELETION_LATEST_VERSION');
  });
  it('no holder deletion during a freeze; issuer and named party stay allowed; a policy that forbids holders is respected', () => {
    expect(code(() => checkDeletionOrder({ ...base, requester: 'holder', content, frozen: true }))).toBe('DELETION_FROZEN');
    expect(() => checkDeletionOrder({ ...base, requester: 'issuer', content, frozen: true })).not.toThrow();
    expect(() => checkDeletionOrder({ ...base, requester: 'named_party', content, frozen: true })).not.toThrow();
    expect(code(() => checkDeletionOrder({ ...base, requester: 'holder', content, policyLetsHolderDelete: false }))).toBe('DELETION_NOT_ALLOWED');
    void contentOf;
  });
  it('envelope deletion: latest never; a holder needs the issuer\'s agreement (test 90, 165 library part)', () => {
    expect(code(() => checkEnvelopeDeletion({ requester: 'issuer', versions: [3], latestVersion: 3, issuerAgreement: false }))).toBe('DELETION_LATEST_VERSION');
    expect(code(() => checkEnvelopeDeletion({ requester: 'holder', versions: [1], latestVersion: 3, issuerAgreement: false }))).toBe('ISSUER_AGREEMENT_REQUIRED');
    expect(() => checkEnvelopeDeletion({ requester: 'holder', versions: [1, 2], latestVersion: 3, issuerAgreement: true })).not.toThrow();
    expect(() => checkEnvelopeDeletion({ requester: 'issuer', versions: [1], latestVersion: 3, issuerAgreement: false })).not.toThrow();
  });
});
