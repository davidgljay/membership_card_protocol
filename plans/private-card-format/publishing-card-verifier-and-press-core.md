# Publishing card-verifier and press-core (prepared, not wired)

Status: the two packages build and pack cleanly. Nothing is published, and neither package is in `scripts/publish-npm-package.sh`, `scripts/deploy-all.sh`, `.github/workflows/deploy-pipeline.yml` or any workflow. `press-core/test/manifest.test.ts` and `card-verifier/test/manifest.test.ts` fail if either scoped name appears in those files, so merging this cannot publish anything.

## Provisional package names

| Directory | npm name | Version |
|---|---|---|
| `press-core/` | `@membership-card-protocol/press-core` | 0.0.1 |
| `card-verifier/` | `@membership-card-protocol/card-verifier` | 0.0.1 |

Both sit under the existing `@membership-card-protocol` npm org. The names are provisional: rename before the first publish if wanted (package.json `name`, the two READMEs, `check:publish`).

## What is ready

- `build` (`tsc -p tsconfig.build.json`, ES2023, no Node types, JS + `.d.ts`) in both; `dist/` is git-ignored; `prepack` runs the build.
- `main`, `types`, `exports`, `files: ["dist", "README.md"]`, `publishConfig.access: public` (without it the first scoped publish returns 402, as happened to the verifier providers), `repository` with `directory`, `private` removed, `sideEffects: false`.
- press-core `exports`: `.` plus `./*` (every module, e.g. `@membership-card-protocol/press-core/subcard`), plus `./package.json`. Nothing outside the repo imports press-core or card-verifier yet; the wallet SDK imports them by source path inside the repo (only `.../src/index.js`, and card-verifier `trust`/`ports`/`governance`), so the subpath map covers those modules when the wallet switches to the package names.
- `engines.node` relaxed from `>=24` to `>=22` for both. The shipped code needs no Node 24 feature (no Node APIs at all; only `globalThis.crypto.getRandomValues`), and the tests run on Node 22.24. The `>=24` came from the test-only DID library (devDependency), which does not constrain consumers.
- **card-verifier bundles press-core's compiled output** (`dist/press-core/src`, next to `dist/card-verifier/src`), with the five `@noble/*` and `@scure/base` pins as its own `dependencies`. Why not a `file:` dependency rewritten by `scripts/rewrite-file-deps.mjs`: that needs the source imports changed to the package name, and 100+ files in card-verifier, wallet-sdk, wallet-service, press-service and integration_tests import `../../press-core/src/index.js` directly (some tests `vi.mock` those paths); the package name would resolve to `dist/`, which would then have to be built before every test run in every CI job. Bundling changes no import and no test. Tradeoff: an app that installs both packages carries two copies of press-core (about 54 modules; the copies share no state, but `instanceof` checks on press-core classes would not cross between them) and versions cannot drift apart except at card-verifier's release. If that matters later, switch card-verifier to `"@membership-card-protocol/press-core": "file:../press-core"` (the rewrite script already turns `file:` into `^<version>` for prod, and into the current `next` version for dev), rewrite the imports with a codemod, and remove the bundling.
- `npm run check:publish` (`scripts/check-publish.mjs`, run after `npm run build`): `npm pack --dry-run` must list the dist files and nothing but dist/README/package.json; dist (comments stripped) must not contain `Buffer`, `node:` or Node-builtin imports; the real tarball is installed into an empty temp project and imported in plain Node ESM. Current result: press-core 54 dist files, 351 exports; card-verifier 82 dist files, 22 exports. The existing source-level browser-safety scans are unchanged.

## What publishing still needs

1. The npmjs.com trusted-publisher steps below (per package).
2. Wiring into the publish tooling (listed below, not done).
3. A decision on whether press-core and card-verifier get dev (`next`) publishes like the other packages or prod only.
4. A first real publish to confirm the dist in a consumer (the wallet) before any app depends on it.

## Exact steps on npmjs.com (repeat for each name)

The repo's own record (`plans/deployment/phase-4-summary.md`, and the header of `scripts/publish-npm-package.sh`): CI publishes with Trusted Publishing (OIDC, no `NODE_AUTH_TOKEN`), each package allows exactly one trusted-publisher entry, and npm answers a mismatch with a generic 404. So the entry must match the workflow and must leave the environment name blank (the same workflow publishes from both the `dev` and `prod` environments).

An npm trusted-publisher entry can only be added to a package that already exists. Therefore, for each of the two names:

1. Sign in to npmjs.com as a member of the `membership-card-protocol` org with publish rights.
2. Create the package name with a first manual publish from a laptop (this is the repo's existing manual path; it needs `NODE_AUTH_TOKEN` or `npm login`):
   ```
   cd press-core          # then the same in card-verifier
   npm ci                 # card-verifier: npm install --no-audit --no-fund
   npm run build && npm run check:publish
   npm publish --access public --tag next      # version 0.0.1; use --tag next so `latest` is not claimed by an unreviewed build
   ```
   (Publish press-core before card-verifier only for tidiness; card-verifier does not depend on it on the registry.) If you prefer not to publish real code, publish a placeholder 0.0.0 instead, but a normal 0.0.1 from the checked build is simpler.
3. Open `https://www.npmjs.com/package/@membership-card-protocol/press-core/access` (and the `card-verifier` equivalent) and find "Trusted Publisher".
4. Choose GitHub Actions and fill in:
   - Organization or user: `davidgljay`
   - Repository: `membership_card_protocol`
   - Workflow filename: `deploy-pipeline.yml` (the file that calls `scripts/deploy-all.sh`; only the filename, with extension)
   - Environment name: leave blank
5. Save. Optionally, under "Publishing access", choose "Require two-factor authentication and disallow tokens" so only the trusted publisher can publish afterwards.
6. Confirm with `npm view @membership-card-protocol/press-core versions` and the same for `card-verifier`.

If a tag-triggered `publish-verifier.yml`-style workflow is used for either package instead of `deploy-pipeline.yml`, use that workflow's filename in step 4; each package allows only one entry.

## Files that would change afterwards (listed, NOT changed)

- `scripts/publish-npm-package.sh`: assumes `<workspace-root>/packages/<name>` with a pnpm workspace (`WORKSPACE_ROOT="$(cd ../.. && pwd)"`, `pnpm install --frozen-lockfile`, `pnpm run build`, `pnpm run test`). press-core and card-verifier are top-level npm packages (press-core has a `package-lock.json`, card-verifier has none and uses a `node_modules` symlink to press-service locally), so either add an npm-mode branch (`npm ci`, `npm run build`, `npm test`) or give each a thin wrapper that does its own install/build/test then calls the shared publish step.
- New wrappers `press-core/scripts/publish.sh` and `card-verifier/scripts/publish.sh` (pattern: `wallet-sdk/scripts/publish.sh`).
- `scripts/deploy-all.sh`: two `publish_step` lines, press-core first, placed before `publish wallet-sdk` if the wallet will depend on them.
- `.github/workflows/deploy-pipeline.yml`: no new job is needed (the `deploy-dev`/`deploy-prod` jobs already run `deploy-all.sh` under OIDC); only check `id-token: write` and the npm upgrade step still apply.
- `scripts/rewrite-file-deps.mjs`: unchanged for the bundling approach; relevant only if card-verifier later switches to a `file:` dependency on press-core.
- Per-package `DEPLOYMENT.md` for each (the other packages have one), and `plans/deployment/phase-4-summary.md`'s list of trusted-publisher packages (currently 7, would be 9).
- `wallet-sdk/package.json` and imports: only when the wallet moves from source-path imports to the published names.
