import { describe, it, expect } from 'vitest';
import { cardIdFromScid, type CardOpener } from '@membership-card-protocol/app-sdk';
import { cardSecretsToJson, newCardSecrets } from '../../../../../press-core/src/index.js';
import { didCardKeysFromSecretsJson } from '../../src/wallet/cardKeys.js';
import { readCard, type ReadCardDeps } from '../../src/cards/readCard.js';

const HOLDER = cardIdFromScid('QmHolderScid');
const POLICY = cardIdFromScid('QmPolicyScid');
const never = async (): Promise<never> => { throw new Error('the face reader must not touch the registry or blobs itself'); };

function world(opts: { policyKey?: boolean; holderKey?: boolean; unreadable?: boolean } = {}) {
  const asked: string[] = [];
  const keys = {
    keyFor: async (card: string) => {
      asked.push('key:' + card);
      if (card === HOLDER) return opts.holderKey === false ? null : new Uint8Array(32).fill(1);
      if (card === POLICY) return opts.policyKey === false ? null : new Uint8Array(32).fill(2);
      return null;
    },
  };
  const opener: CardOpener = {
    open: async ({ card }) => {
      asked.push('open:' + card);
      if (opts.unreadable) return { code: 'KEY_COMMITMENT_MISMATCH' };
      if (card === HOLDER) return { fields: { display_name: 'Ada' }, policy: { scid: 'QmPolicyScid', version: 1 }, issuer: { scid: 'QmIssuerScid' } };
      return { fields: { title: 'Members' }, policy: null, issuer: null };
    },
  };
  const deps: ReadCardDeps = { registry: { status: never, entry: never, entries: never, subHead: never, appList: never }, blobs: { getBlob: never, getDidLog: never }, keys, opener };
  return { deps, asked };
}

describe('readCard', () => {
  it('returns the face: fields, policy and issuer card id, all read through the interfaces', async () => {
    const { deps, asked } = world();
    const r = await readCard(HOLDER, deps);
    expect(r).toEqual({ ok: true, face: { card: HOLDER, fields: { display_name: 'Ada' }, policy: { title: 'Members' }, issuerCard: cardIdFromScid('QmIssuerScid') } });
    expect(asked).toEqual(['key:' + HOLDER, 'open:' + HOLDER, 'key:' + POLICY, 'open:' + POLICY]);
  });

  it('a policy whose key is not held gives policy: null, not a failure', async () => {
    const { deps } = world({ policyKey: false });
    const r = await readCard(HOLDER, deps);
    expect(r.ok && r.face.policy).toBeNull();
  });

  it('no key held is a code, KEY_MISSING', async () => {
    const { deps } = world({ holderKey: false });
    expect(await readCard(HOLDER, deps)).toEqual({ ok: false, code: 'KEY_MISSING' });
  });

  it('a card that will not open is CARD_UNREADABLE with the opener code (spec 7.1: do not rely on it)', async () => {
    const { deps } = world({ unreadable: true });
    expect(await readCard(HOLDER, deps)).toEqual({ ok: false, code: 'CARD_UNREADABLE', detail: 'KEY_COMMITMENT_MISMATCH' });
  });
});

describe('readCard with the wallet keyring as the content key source', () => {
  const entryFor = (card: string, keyByte: number) => {
    const secrets = newCardSecrets();
    const keys = didCardKeysFromSecretsJson(cardSecretsToJson(secrets), { scid: card === HOLDER ? 'QmHolderScid' : 'QmPolicyScid', card });
    return { cardAddress: card, privateKey: keys.signing.secretKey, card: { ...keys, content: { key: new Uint8Array(32).fill(keyByte), previous: [] } } };
  };

  it('opens the card and its policy with the keys the keyring holds; no other key source is needed', async () => {
    const { deps, asked } = world();
    const keyed: Array<[string, Uint8Array]> = [];
    const opener: CardOpener = { open: async (i) => { keyed.push([i.card, i.key]); return deps.opener.open(i); } };
    const r = await readCard(HOLDER, { registry: deps.registry, blobs: deps.blobs, opener, keyring: [entryFor(HOLDER, 1), entryFor(POLICY, 2)] });
    expect(r.ok).toBe(true);
    expect(keyed.map(([c, k]) => [c, k[0]])).toEqual([[HOLDER, 1], [POLICY, 2]]);
    expect(asked.some((a) => a.startsWith('key:'))).toBe(false); // the other source was never asked
  });

  it('a card the keyring does not hold falls to the other source; with neither it is KEY_MISSING', async () => {
    const { deps } = world();
    const r = await readCard(HOLDER, { ...deps, keyring: [entryFor(POLICY, 2)] });      // policy from the keyring, holder from `keys`
    expect(r.ok).toBe(true);
    const none = await readCard(HOLDER, { registry: deps.registry, blobs: deps.blobs, opener: deps.opener, keyring: [] });
    expect(none).toEqual({ ok: false, code: 'KEY_MISSING' });
  });
});
