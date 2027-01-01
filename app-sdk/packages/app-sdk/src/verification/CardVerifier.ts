import { CardVerifier } from '@membership-card-protocol/verifier';
import type { IpfsProvider, VerifierConfig } from '@membership-card-protocol/verifier';
import type { CardVerifierPort, PressDeps } from '../press/interfaces.js';

/**
 * Step 6.2: builds the SDK's shared card verifier on the press and verifier
 * client interfaces. The verifier reads only through `RegistryReader`,
 * `BlobReader` and `ContentKeySource` and writes only through `PressClient`.
 * There is no chain RPC provider, no IPFS provider and no gateway default.
 * The caller passes `create`, the card-verifier's own constructor (for
 * example `(deps, config) => new CardVerifier(deps, config)`), so this SDK
 * does not depend on the card-verifier package or on press-core. Whatever
 * `create` returns is surfaced unmodified: results are structured (`result`
 * name and `reason` code), and this module adds no wording and makes no
 * decision for a screen.
 */
export interface CreatePressCardVerifierOptions<C> extends PressDeps {
  /** The verifier's configuration (governance, trusted roots, clock), passed through unchanged. */
  config: C;
  create: (deps: PressDeps, config: C) => CardVerifierPort;
}

export function createPressCardVerifier<C>(options: CreatePressCardVerifierOptions<C>): CardVerifierPort {
  const { create, config, ...deps } = options;
  return create(deps, config);
}

/**
 * Legacy (superseded 2026-12-31): the pre-private-card-format verifier, still
 * used by the envelope, login and sub-card call sites that are not part of
 * step 6.2. It takes a chain `RpcProvider` and an `IpfsProvider`. Unlike
 * before, no IPFS gateway is bundled as a default: `ipfs` is required, so
 * nothing in this package opens a gateway connection on its own.
 */
export interface CreateCardVerifierOptions extends Omit<VerifierConfig, 'ipfs'> {
  ipfs: IpfsProvider;
}

export function createCardVerifier(options: CreateCardVerifierOptions): CardVerifier {
  return new CardVerifier(options);
}

export { CardVerifier };
export type {
  CardVerifierPort,
  CardCheck,
  CardResultName,
  CardKeyResolver,
  CardOpener,
  PressDeps,
} from '../press/interfaces.js';
export type {
  RpcProvider,
  IpfsProvider,
  VerifierConfig,
  CardEntry,
  CardDocument,
  SubCardDocument,
  SignedMessageEnvelope,
  SignatureEntry,
  VerifyCardOptions,
  EnvelopeVerificationResult,
  SignatureVerificationResult,
  CardVerificationResult,
} from '@membership-card-protocol/verifier';
