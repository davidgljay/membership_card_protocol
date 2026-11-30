# UX test harness (ux.membershipcard.io)

Self-guided user tests of the wallet prototype: per-person links, optional camera + voice, click/tap replay, a 5-question survey, emails.
Plans: `../plans/ux-test-harness-*.md` · Setup: `../plans/ux-test-harness-cloudflare-setup.md` · Wording: [`COPY.md`](COPY.md)

```
public/            static pages: test page (/t/<token> → test.html), admin (/admin), prototype + vendor (built)
functions/api/     Pages Functions: session/* (participant uploads) and admin/* (Access-protected)
lib/               shared server code: emails, admin check, R2 helpers
migrations/        D1 schema
scripts/copy.mjs   COPY.md → public/copy.json + lib/copy.json
build.sh           builds the prototype in test mode into public/prototype, copies rrweb, builds copy
```

## Run locally

```bash
npm install
./build.sh
npx wrangler d1 migrations apply ux_harness --local
printf 'ADMIN_LOCAL=1\nNOTIFY_EMAIL=you@example.com\nFROM_EMAIL=UX <ux@mail.membershipcard.io>\n' > .dev.vars   # never commit
npx wrangler pages dev public --port 8788
```

Open http://localhost:8788/admin/ to make a link, then open the link. Without `RESEND_API_KEY`, emails are printed to the terminal instead of sent.

## Deploy (Cloudflare Pages, Git-connected)

- Root directory: `ux-harness` · Build command: `npm ci && ./build.sh` · Output: `public`
- First deploy only: `npx wrangler d1 migrations apply ux_harness --remote`
- `wrangler.toml` holds the bindings and `EMAIL_MODE`. Keep `EMAIL_MODE = "test"` until David approves real email (D21).
- Secrets live only in the dashboard: `RESEND_API_KEY`. Plain variables there: `NOTIFY_EMAIL`, `FROM_EMAIL`; optionally `ACCESS_TEAM_DOMAIN` (e.g. `yourteam.cloudflareaccess.com`) and `ACCESS_AUD` so admin functions verify Access's signature too.

## What gets recorded

- Replay (rrweb) of the test page and the prototype frame, inputs masked, uploaded every 5 s → R2 `sessions/<id>/events/`.
- If allowed: front camera + mic, 5 s slices → R2 `sessions/<id>/media/`.
- Markers: each screen shown, shift sign-up, Done, camera on/off.
- D1: participants, sessions, media index, answers. R2 lifecycle deletes after 90 days; admin delete removes immediately.
