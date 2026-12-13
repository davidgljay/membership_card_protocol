import {
  holderDetailsFieldsProblem,
  type HolderDetailsFields,
  type HolderDetailsPhoto,
  type StorageProvider,
} from '@membership-card-protocol/app-sdk';

/**
 * A card's details profile (`holder_details.md §2`): the holder's own,
 * self-asserted presentation data for ONE card, with per-field defaults for
 * the share sheet. It is never part of a `CardDocument` and never goes to
 * IPFS, the registry, the press, an issuance record or a SCIP. It is stored
 * on the device, and backed up only as ciphertext (`backup.ts`).
 */
export type ShareDefault = 'on' | 'off' | 'ask';

/** The photo field's profile value: the plaintext image and its key stay in the (encrypted) profile; only `reference` ever travels. */
export interface PhotoProfileValue {
  /** base64url plaintext image (metadata already stripped, at most 512x512). */
  image: string;
  /** What recipients get: URL of the encrypted blob, its key, the plaintext hash and type. */
  reference: HolderDetailsPhoto;
  /** The blob's id on the holder's wallet service, for deleting it when the photo is replaced or removed. Never shared. */
  blob_id: string;
}

export type ProfileValue = string | number | boolean | PhotoProfileValue;

export interface DetailsProfileField {
  value: ProfileValue;
  share_default: ShareDefault;
  /** A card predicate (`card_protocol_spec.md` Predicate System). The wallet builds it as `chain_includes` on a policy pointer. */
  audience?: Record<string, unknown>;
}

export interface DetailsProfile {
  /** The card pointer this profile belongs to. Profiles are per card and never linked. */
  card: string;
  fields: Record<string, DetailsProfileField>;
  updated_at: string;
}

/** All of a holder's profiles, keyed by card pointer: the plaintext of the backup blob. */
export interface DetailsProfileSet {
  version: 1;
  profiles: Record<string, DetailsProfile>;
}

export function emptyProfileSet(): DetailsProfileSet {
  return { version: 1, profiles: {} };
}

export function isPhotoProfileValue(v: unknown): v is PhotoProfileValue {
  return !!v && typeof v === 'object' && 'reference' in v && 'image' in v && 'blob_id' in v;
}

/** The wire form of one profile value: a photo becomes its reference only. */
export function toWireValue(value: ProfileValue): string | number | boolean | HolderDetailsPhoto {
  return isPhotoProfileValue(value) ? value.reference : value;
}

/**
 * Picks `names` from a profile as attachment `fields`. Throws on a name the
 * profile doesn't hold (a share sheet can only offer what exists) or on
 * values the protocol would reject.
 */
export function selectFields(profile: DetailsProfile, names: readonly string[]): HolderDetailsFields {
  const out: Record<string, unknown> = {};
  for (const name of names) {
    const field = profile.fields[name];
    if (!field) throw new Error(`selectFields: profile has no field "${name}"`);
    out[name] = toWireValue(field.value);
  }
  if (names.length > 0) {
    const problem = holderDetailsFieldsProblem(out);
    if (problem) throw new Error(`selectFields: ${problem}`);
  }
  return out as HolderDetailsFields;
}

/** A problem with the profile as a whole, or null. */
export function profileProblem(profile: DetailsProfile): string | null {
  const names = Object.keys(profile.fields);
  if (names.length === 0) return null;
  const wire: Record<string, unknown> = {};
  for (const n of names) {
    const f = profile.fields[n]!;
    if (!['on', 'off', 'ask'].includes(f.share_default)) return `${n}: share_default must be on, off or ask`;
    wire[n] = toWireValue(f.value);
  }
  return holderDetailsFieldsProblem(wire);
}

// ─── Device storage ─────────────────────────────────────────────────────────

const DEFAULT_KEY = 'holder-details-profiles';

/**
 * The on-device profile set. Held through the injected {@link StorageProvider};
 * `holder_details.md §2` requires it be encrypted at rest with the platform
 * keystore, so hosts MUST pass a provider that does that (the SDK has no
 * keystore-encryption provider of its own, and the profile is not stored under
 * `decryption_key`, which a device never keeps).
 */
export class DetailsProfileStore {
  constructor(
    private readonly storage: StorageProvider,
    private readonly key: string = DEFAULT_KEY
  ) {}

  async load(): Promise<DetailsProfileSet> {
    const raw = await this.storage.get(this.key);
    if (!raw) return emptyProfileSet();
    const parsed = JSON.parse(new TextDecoder().decode(raw)) as DetailsProfileSet;
    if (parsed?.version !== 1 || typeof parsed.profiles !== 'object') throw new Error('DetailsProfileStore: unreadable profile set');
    return parsed;
  }

  async save(set: DetailsProfileSet): Promise<void> {
    await this.storage.set(this.key, new TextEncoder().encode(JSON.stringify(set)));
  }

  async getProfile(card: string): Promise<DetailsProfile | undefined> {
    return (await this.load()).profiles[card];
  }

  async setProfile(profile: DetailsProfile): Promise<void> {
    const problem = profileProblem(profile);
    if (problem) throw new Error(`DetailsProfileStore.setProfile: ${problem}`);
    const set = await this.load();
    set.profiles[profile.card] = profile;
    await this.save(set);
  }

  async deleteProfile(card: string): Promise<void> {
    const set = await this.load();
    delete set.profiles[card];
    await this.save(set);
  }
}
