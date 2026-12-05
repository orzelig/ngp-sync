# 0015. The key vault fails closed, and identity stays up

- **Status:** accepted
- **Date:** 2026-12-04

## Context

ADR 0010 puts one data key per account in a vault file inside identity,
wrapped by `VAULT_MASTER_KEY`, and handed to go-sync on an internal unwrap
route. `docs/design/sync-data-lock.md` holds the contract. ngp-sync#29 builds
the vault. Its design pass settled how it is built in identity, and four
points the design document left open. The design document is the contract
where it and #29's body differ: `/vault/create` takes `SYNC_ADMIN_SECRET`,
`/vault/sealed` exists, a probe of the sync table comes before any key is
made, and `cutover` is validated.

Identity also serves sign-in with X, the account page and Delete my account.
A mistake in a new secret on the VM must not take those down. A mistake must
not quietly hand out or create the wrong keys either: once go-sync seals with
them (#30), a key the backup does not hold is data lost.

## Decision

- **A bad vault configuration turns the vault off; identity keeps running.**
  A missing or malformed `VAULT_MASTER_KEY`, one that equals another secret, a
  `VAULT_INTERNAL_SECRET` under 32 characters, no sync table to probe, a
  `vault.json` that does not parse or whose `cutover` is missing, zero or in
  the future, a check value that does not open, or a failed rotation: identity
  logs one line saying why (never a key or a secret), the vault's routes answer
  503, and nothing in the file is written. The `:8302` listener starts either
  way, so go-sync can tell an off vault from identity being down.
- **`vault.json` carries a `check` value**: an empty plaintext wrapped by the
  master key with aad `"ngp-vault-check|" + v`. The vault starts only when it
  opens. A wrong key pasted under the right version number keeps the vault
  off, instead of wrapping new accounts' keys with a key that is about to be
  put right. Rotation wraps it again with the entries, in the same save.
- **`cutover` is set when the vault first starts ready**, in the one save that
  creates `vault.json`, and never rewritten. The file is never created while
  the vault is off. The 90 days for tokens without `dev` count from then.
- **Destroying an entry needs no master key.** It removes the entry from the
  file and saves. Account deletion destroys the data key even while the vault
  is off. No entry, or no file, is success with no write; a file that does not
  parse fails the delete with a 500, before the account record goes.
- **The unwrap's checks and the create-if-missing run under the store's
  lock** (`Store.WithSignIn`, `Store.WithClientID`), which `BeginDelete` also
  takes. A delete in progress refuses every unwrap with 403 `account`, and no
  unwrap can put an entry back after the delete destroyed it. The probe of the
  sync table is an HTTP call, so it runs before either lock; the entry is
  looked up again under both before anything is inserted. Lock order: `a.mu`,
  the store's lock, the vault's. The vault's lock is held across the file's
  save, and across no other lock and no HTTP call.
- **Identity never mints an access token without `dev`.**
  `mintAccessToken` refuses an empty device ID.
- **Refusals answer `{"error":"<word>"}`**: `method`, `internal`, `request`,
  `token`, `account`, `device`, `legacy`, `unavailable`, and `entry` on
  `/vault/sealed`. `/vault/create`'s 409 and every 204 have no body. No
  refusal carries a key. Callers decide on the status code.

## What this rules out

- **Exiting identity on a bad vault configuration.** It is louder, but compose
  would restart identity in a loop and take sign-in and account deletion down
  with it. The log line and the 503 are loud enough.
- **Checking the master key by opening every entry at start**, with no
  `check` value. An empty vault could not be checked, and one damaged entry
  would turn the vault off for every account.
- **Checking the account, then calling the vault, with no shared lock.** A
  delete could finish between the check and the create and leave an entry for
  an account that no longer exists.
- **A sweep of entries whose account is gone.** If `identity.json` were ever
  restored from an older copy, a sweep would destroy the keys of real
  accounts. The runbook has the operator remove them by hand after a restore.
- **A token-minting path without a device**, for tests or scripts: one such
  path is enough to mint tokens that the vault cannot tie to a device.

## What would make this worth revisiting

- Sync starts depending on the vault (#30) and an off vault turns out to go
  unnoticed for too long: then a health check or an alert on the "vault is
  off" line, not an exit.
- The vault moves to Cloud KMS: the check value becomes a KMS call, and a
  KMS outage needs its own answer.
- Identity's store grows past one file and one lock: the shared-lock rule
  has to be carried into whatever replaces it.
