# UX Test Harness — Setup Guide for David (D19)

About 45 minutes. Everything here is free-tier. You'll create the accounts and resources; Claude writes the code, which uses them by name. **Never paste keys into chat or the repo.** Keys go only into Cloudflare's own settings (step 7).

Names used below. Keep them as written, since the code expects them:

| Thing | Name |
|---|---|
| Pages project | `ux-harness`, built from the `mcard_ux` repo (root directory `ux-harness`) |
| R2 bucket | `ux-sessions` |
| D1 database | `ux_harness` |
| Site address | `ux.membershipcard.io` |

---

## 0. Check where membershipcard.io's DNS lives

Cloudflare Access, which locks the admin pages to you, only works when the domain's DNS runs through Cloudflare. Check your domain registrar's dashboard for the nameservers:

- **Already on Cloudflare** (nameservers end in `ns.cloudflare.com`): skip to step 1.
- **Elsewhere** (GoDaddy, Namecheap, Google/Squarespace, etc.): move DNS to Cloudflare. It's free, and the landing site on GitHub Pages keeps working.
  1. In Cloudflare, choose **Add a domain**, enter `membershipcard.io`, and pick the Free plan.
  2. Cloudflare copies your existing DNS records. **Check that the GitHub Pages records came over**: the four `A` records `185.199.108–111.153` for the apex, and the `www` CNAME if you have one. Set them to **DNS only** (grey cloud) so GitHub keeps serving its HTTPS certificate. Also check any MX/TXT email records.
  3. At your registrar, replace the nameservers with the two Cloudflare gives you. It usually takes minutes, sometimes a few hours.
  4. When Cloudflare shows the domain as **Active**, load membershipcard.io to confirm it still works.

*If you'd rather not move DNS,* tell Claude. The fallback is a password on `/admin`, stored as a Cloudflare secret. It works, but it's weaker than an email login.

## 1. Cloudflare account

Sign up at dash.cloudflare.com, or use your existing account. Turn on two-factor login under **My Profile → Authentication**.

## 2. R2 bucket for recordings

1. Go to **R2 Object Storage**. You'll be asked to add a payment method; the free tier covers 10 GB, and this project should stay well under it.
2. Choose **Create bucket**, name it `ux-sessions`, and use the automatic location.
3. Open the bucket → **Settings** → **Object lifecycle rules** → **Add rule**:
   - Name: `delete-after-90-days`
   - Applies to: all objects
   - Action: **Delete objects** 90 days after upload
4. Leave **Public access** off. Recordings are only ever read through the admin pages.

## 3. D1 database

Go to **Storage & Databases → D1 → Create database**, name it `ux_harness`, and leave the location on automatic. Don't add tables. Claude's schema file creates them.

## 4. Pages project

1. Go to **Workers & Pages → Create → Pages**.
2. Pick **Connect to Git** and choose the **`mcard_ux`** repo only (when GitHub asks which repositories the Cloudflare app may see, pick "Only select repositories" → `mcard_ux`).
3. Project name: `ux-harness`. Production branch: `main`. Build settings:
   - Root directory: `ux-harness`
   - Build command: `npm ci && ./build.sh`
   - Build output directory: `public`
4. **No bindings to add by hand.** `mcard_ux`'s `ux-harness/wrangler.toml` connects the R2 bucket and the database, so the dashboard shows them as managed by that file. Claude needs one thing from you: the **D1 database ID**. Find it under D1 → `ux_harness`; it looks like `1a2b3c4d-…`. It isn't a secret, so you can paste it in chat. If you used direct upload instead of Git, tell Claude and it will deploy with `wrangler`.

## 5. Custom domain

In the Pages project, go to **Custom domains → Set up a domain**, enter `ux.membershipcard.io`, and confirm. With DNS on Cloudflare, the CNAME is added for you. Make sure it's **Proxied** (orange cloud), because Access needs that.

## 6. Lock the admin pages (Cloudflare Access)

1. Go to **Zero Trust** (left sidebar). On first visit, pick a team name and the Free plan (up to 50 users).
2. Go to **Settings → Authentication** and make sure **One-time PIN** is on. It emails you a code, so no extra login provider is needed.
3. Go to **Access → Applications → Add an application → Self-hosted**:
   - Name: `UX harness admin`
   - Public hostname: `ux.membershipcard.io`, path `admin`
   - Add a second hostname row: `ux.membershipcard.io`, path `api/admin`
   - Policy: name `David only`, action **Allow**, include **Emails** → your email address
   - Session duration: 24 hours
4. Save. Then add a second application the same way for `ux-harness.pages.dev`, paths `admin` and `api/admin`. This covers the project's built-in address, which would otherwise bypass the lock.
5. In a private browser window, open `https://ux.membershipcard.io/admin`. You should get a Cloudflare login page asking for your email. (Until Claude deploys, you'll see a not-found page behind it, which is fine.)

## 7. Resend (email)

1. Sign up at resend.com. The free plan allows 100 emails a day and 3,000 a month, and each cc counts as one. One test session sends 3 emails (your notice, plus the thank-you and its cc to you), so that's plenty.
2. Go to **Domains → Add domain**. Use `mail.membershipcard.io`; a subdomain keeps this separate from any email you use on the main domain. Resend shows a few DNS records (SPF, DKIM, and optionally DMARC). Add them in Cloudflare DNS as **DNS only**, then press **Verify** in Resend.
3. Go to **API Keys → Create API key**: name `ux-harness`, permission **Sending access**, restricted to `mail.membershipcard.io`. Copy it once.
4. Back in the Cloudflare Pages project, go to **Settings → Variables and Secrets** and add, for Production and Preview:
   - `RESEND_API_KEY` (type **Secret**): the key you just copied
   - `NOTIFY_EMAIL` (text): the address where you want session notices
   - `FROM_EMAIL` (text): e.g. `Membership Card UX <ux@mail.membershipcard.io>`

   Then delete the copied key from your clipboard and notes.

## 8. Tell Claude you're done

Reply with: "Setup done. DNS on Cloudflare: yes/no. Git or direct upload. D1 ID: …" **Don't include the Resend key.** Claude then adds the D1 ID to `wrangler.toml`, creates the tables (`wrangler d1 migrations apply ux_harness --remote`), and runs an end-to-end test with email still in test mode (everything goes only to you).

---

### Later: deleting recordings

- **One session:** use **Delete this session** on its admin review page. It removes the R2 files and the database rows.
- **Everything, when the UX work is done:** in R2, open `ux-sessions` → select all → Delete, then in D1 run `DELETE FROM answers; DELETE FROM sessions;` from the console. Or ask Claude for a one-click "delete all recordings" button on the admin page.
- The 90-day lifecycle rule deletes anything you forget.
