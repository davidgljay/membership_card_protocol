# Wallet prototype (lo-fi)

Rough, clickable wireframes for the membership card wallet. Grayscale and sketch type on purpose, so reviewers react to structure, not polish. Mock data only: no network calls, no real keys.

Built with Expo (React Native + react-native-web) so screens port to React Native. Components use only React Native primitives (`src/kit.tsx`). Navigation is a tiny state navigator in `App.tsx`; the real app would use Expo Router.

- Screen IDs follow `design_briefs/03_roles_vocabulary_and_ia.md` §Information architecture.
- Copy follows Brief 03 §Vocabulary.
- Plan: `plans/wallet-wireframes-implementation-plan.md` Phase 3.

## Run

    npm install
    npx expo start --web          # dev
    npx expo export -p web        # static build in dist/

Open a screen directly with its ID in the URL hash, e.g. `#J1`.
