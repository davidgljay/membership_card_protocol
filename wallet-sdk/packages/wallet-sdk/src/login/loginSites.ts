/**
 * The login-site list for option A of `plans/private-card-format/login-requester-binding.md`: fetch the governance
 * record chain and the login-site list, verify them, and hand the wallet the entries for an origin. Fails closed.
 *
 * What is verified is the press-core / card-verifier governance code, not a copy: this package has no dependency on
 * them, so the host passes their two functions as a {@link LoginSitesKit} (as it does for the card-creation kit).
 *   - `governanceView` checks the whole record chain from the built-in genesis hash: every record is signed by the
 *     threshold (2 of 3) of the PREVIOUS record's committee, is linked by hash, is within its 90 days, and a record that
 *     adds trust waits its delay (7 days from the independent holder's receipt, 21 without one).
 *   - `usableLoginSites` checks the list against the active record: signed by the record's login-site key, not below
 *     the record's minimum, not expired, not older than the holder's copy, and a new site counts only 24 hours after the
 *     independent holder's signed receipt.
 * Any failure, an expired active record, or an unreachable source gives no entries, and the wallet then refuses the
 * request with `LOGIN_REQUESTER_BINDING_MISMATCH`.
 */
import type { LoginSiteEntry } from '@membership-card-protocol/verifier';

/** What the governance code reports about a site of the list. `requester_did` and `requester_pubkey` are the option A fields. */
export interface ListedLoginSite {
  origin: string;
  requester_did?: string;
  requester_pubkey?: string;
}

/** The two governance functions the wallet needs (press-core rules, exported by the card-verifier). */
export interface LoginSitesKit<Rec = unknown, Chain = unknown, List = unknown, Witness = unknown> {
  /** card-verifier `governanceView`: throws on a broken chain; `active.record` is the record that counts at `now` (ms). */
  governanceView(chain: Chain, now: number): { active: { record: Rec }; expired: boolean };
  /** card-verifier `usableLoginSites`: throws when the list does not verify against `rec`. */
  usableLoginSites(
    rec: Rec,
    current: { list: List; witness: Witness | null },
    history: { list: List; witness: Witness | null }[],
    now: number,
    holderReachable: boolean
  ): ListedLoginSite[];
}

/** A record as the press serves it (`GET /v1/governance` → `chain`): the record plus the holder's receipts. */
export interface RecordPackageLike {
  record: unknown;
  witness: unknown[];
}
export interface LoginListsFetch {
  current: { list: unknown; witness: unknown | null };
  /** earlier versions with their receipts, oldest first */
  history: { list: unknown; witness: unknown | null }[];
  /** false when the independent holder could not be reached: the previous list stays, nothing new is added */
  holderReachable: boolean;
}
/** Where the records and lists come from. The wallet supplies a source that goes through oblivious fetch. */
export interface LoginSitesSource {
  fetchGovernance(): Promise<{ chain: RecordPackageLike[] }>;
  fetchLoginLists(): Promise<LoginListsFetch>;
}

export interface CreateLoginSitesProviderOptions {
  kit: LoginSitesKit<never, never, never, never> | LoginSitesKit;
  /** `recordHash` of version 1, shipped with the software (PR 8.1). */
  genesisHash: string;
  /** Records up to this version shipped with the software and count at once (default 1). Later ones count by the delay rules. */
  builtInThrough?: number;
  source: LoginSitesSource;
  now?: () => Date;
  /** First time this install saw a record version (ms), for the 21-day fallback. Default: remembered in memory from the first fetch. */
  firstSeen?: (version: number) => number | undefined;
  /** How long fetched material is reused before fetching again; it is verified again on every call. Default 10 minutes. */
  ttlMs?: number;
  /** Called with the reason whenever the provider fails closed. */
  onError?: (error: unknown) => void;
}

type Fetched = { at: number; chain: RecordPackageLike[]; lists: LoginListsFetch };

/**
 * A `loginSites` provider for `fetchAndValidateLoginRequest` and `resolveEffectiveServices`: given an origin, the
 * verified entries `{ origin, requester_did, requester_pubkey }` for it, or `[]` when anything does not verify.
 */
export function createLoginSitesProvider(options: CreateLoginSitesProviderOptions): (origin: string) => Promise<LoginSiteEntry[]> {
  const now = options.now ?? (() => new Date());
  const ttl = options.ttlMs ?? 10 * 60_000;
  const builtIn = options.builtInThrough ?? 1;
  const seen = new Map<number, number>();
  let cache: Fetched | null = null;
  const kit = options.kit as unknown as LoginSitesKit<unknown, unknown, unknown, unknown>;

  const load = async (t: number): Promise<Fetched> => {
    if (cache && t - cache.at < ttl) return cache;
    const [gov, lists] = await Promise.all([options.source.fetchGovernance(), options.source.fetchLoginLists()]);
    if (!gov || !Array.isArray(gov.chain) || gov.chain.length === 0) throw new Error('LOGIN_SITES_NO_GOVERNANCE: the source returned no record chain');
    if (!lists || !lists.current || typeof lists.current !== 'object' || !Array.isArray(lists.history) || typeof lists.holderReachable !== 'boolean') {
      throw new Error('LOGIN_SITES_NO_LIST: the source returned no login-site list');
    }
    cache = { at: t, chain: gov.chain, lists };
    return cache;
  };

  return async (origin: string): Promise<LoginSiteEntry[]> => {
    try {
      const t = now().getTime();
      const { chain, lists } = await load(t);
      const records = chain.map((pkg) => {
        const version = (pkg.record as { version: number }).version;
        if (version <= builtIn) return { pkg, ev: { builtIn: true } };
        if (!seen.has(version)) seen.set(version, t);
        return { pkg, ev: { firstSeen: options.firstSeen?.(version) ?? seen.get(version)! } };
      });
      const view = kit.governanceView({ genesisHash: options.genesisHash, records }, t);
      if (view.expired) throw new Error('governance_expired: the active governance record has expired, so no login site can be trusted');
      const sites = kit.usableLoginSites(view.active.record, lists.current, lists.history, t, lists.holderReachable);
      return sites
        .filter((s) => s.origin === origin && typeof s.requester_did === 'string' && typeof s.requester_pubkey === 'string')
        .map((s) => ({ origin: s.origin, requester_did: s.requester_did!, requester_pubkey: s.requester_pubkey! }));
    } catch (error) {
      options.onError?.(error);
      return [];
    }
  };
}

/**
 * A source that reads the press's `GET /v1/governance` (`{ chain, adopted }`) and one URL for the login-site lists
 * (`{ current, history, holderReachable? }`, the independent holder's copy). `fetchJson` is the wallet's oblivious
 * fetch. An unreachable list URL is an error (the provider then fails closed), so `holderReachable` is true
 * unless the answer says otherwise.
 */
export function createHttpLoginSitesSource(options: {
  pressUrl: string;
  listUrl: string;
  fetchJson: (url: string) => Promise<unknown>;
}): LoginSitesSource {
  return {
    async fetchGovernance() {
      const body = (await options.fetchJson(`${options.pressUrl.replace(/\/$/, '')}/v1/governance`)) as { chain?: RecordPackageLike[] } | null;
      if (!body || !Array.isArray(body.chain)) throw new Error('LOGIN_SITES_NO_GOVERNANCE: GET /v1/governance returned no chain');
      return { chain: body.chain };
    },
    async fetchLoginLists() {
      const body = (await options.fetchJson(options.listUrl)) as Partial<LoginListsFetch> | null;
      if (!body || !body.current || !Array.isArray(body.history)) throw new Error('LOGIN_SITES_NO_LIST: the list URL returned no current list');
      return { current: body.current, history: body.history, holderReachable: body.holderReachable ?? true };
    },
  };
}
