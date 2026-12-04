# Forgot password

A person who forgot their password asks for a link by email and chooses a new one. **Off by default.** It turns on only when mail is configured (`MAIL_PROVIDER`, see `.env.example`) **and** `PASSWORD_RESET_URL` is set. The server is `src/api/features/auth/password-reset.{service,controller}.ts`; the tests are `tests/api/features/auth/password-reset.test.ts`.

## The switch

- **Off** (no mail, or `PASSWORD_RESET_URL` empty): both routes answer `404`, nothing is mailed, `/api/auth/me` has no `providers.passwordReset`, and the login screen shows no link.
- **On**: `/api/auth/me` returns `providers.passwordReset.url`, and the login screen shows "Forgot password?" pointing to it.

`PASSWORD_RESET_URL` is the page that hosts the two forms (ask for a link; choose the new password). This edition does not ship those pages: a deployment hosts them in its own front end. When that page lives on another origin, add the origin to `CORS_ORIGIN` so the browser can call the routes below. The routes are called from the browser, so the credential rate limit sees the person's IP, not a server's.

## The routes

Both are public (no cookie, no API key) and both spend the credential rate-limit budget (`src/api/middlewares/rateLimit.ts`).

- `POST /api/auth/password/forgot {email}` always answers `200 {"success":true}`, before looking anything up, so neither the body nor the timing tells whether the address has an account. For an account, it mails `PASSWORD_RESET_URL#token=…`. The token sits in the fragment, so it never reaches a server log or a `Referer`. Per address: one mail a minute and five a day, in memory, on top of the per-IP limit.
- `POST /api/auth/password/reset {token, password}` stores the new password (8 to 256 characters) and answers `200`. An invalid, expired, used or voided link answers `410`. It opens no session: the person signs in afterwards.

## What carries the guarantee

- **The token** is an action token (`src/api/lib/action-token.ts`, purpose `password-reset`), signed with a key derived from `JWT_SECRET` for this purpose alone. A session cookie is not accepted as a reset token, and the reverse is also true. It lives 30 minutes.
- **Single use without storage.** The token carries the `passwordFingerprint` of the hash it was issued under (absent for a Google-only account). The reset is accepted only while that still matches the stored hash. Setting the new password changes the hash, so the link stops working. Any other change (Settings, `bun set-admin`, another reset) voids it as well.
- **Every session ends.** Sessions carry the same fingerprint (`src/api/lib/auth.ts`), so the new hash revokes them all. The account's open sockets are closed with `CREDENTIALS_CHANGED`. The write is a compare-and-swap on the checked hash, so two resets racing on one link cannot both land.
- **A Google-only account** can set a password this way: whoever controls the mailbox can already sign in through Google.

## What it does not do

No table, no migration, no audit entry (a self-service password change is not audited either), and no new dependency. Sign-in, sessions, passkeys and Google sign-in are unchanged.
