# 0010. Synced data is locked with keys in a separate vault

- **Status:** accepted
- **Date:** 2026-12-03

## Context

Most synced data is stored readable today. Chromium's default mode encrypts
only passwords and a few similar types; bookmarks, history, open tabs and the
reading list sit in go-sync's table as plain data. The one key that exists, the
keystore key for passwords, is derived by go-sync from `SYNC_JWT_SECRET`
(`KeystoreKeyForClient` in `gosync/0001-ngp-jwt-auth.patch`), beside the data,
at any time, with no one signed in.

Or asked (ngp-sync#27) for synced data to be locked on NGP's servers by
default, with the keys in a separate vault that opens only for a signed-in
device or web session; for signed-in users to reach their data on the web; for
a lost device to lose nothing; and for an optional passkey lock, designed now
and shipped later. X sign-in stays the only required step.

Three picks were made at the design gates on #27 by zelig on 2026-12-03,
through the NGP control session, under Or's mandate: who locks the data
("Server now, devices with the passkey lock"), where the vault lives ("In
identity, with its own master key"), and what the web viewer shows
("Bookmarks, history, open tabs, reading list"). Control added requirements
with each pick, on the issue.

Constraints: the VM is a 1 GB e2-micro; identity is standard-library only and
already has its own volume and reads the sync table read-only; shipped ngp.31
browsers hold one static access token with no refresh and cannot enter a key;
the published wording says sync "is not end-to-end encrypted: our server holds
the keys and can read it", and must stay true.

The full design, with the contracts and the follow-on issues' texts, is
`docs/design/sync-data-lock.md`.

## Decision

- **Under the default lock the server holds the keys and can read the data.**
  The lock protects against a copy of the sync table, of Redis or of
  identity's volume leaking on its own. It does not protect against a live
  break-in on the VM or a copy of the whole VM disk, which holds the master key
  and the data together. No text says otherwise, and the default lock adds no
  user-facing sentence anywhere.
- **The server seals; the devices do so only under the passkey lock.** go-sync
  seals every row before writing it, with a per-account 32-byte **data key**.
  NGP Browser and NGP Phone need no change for the default lock.
- **The sealed format** replaces `Specifics` with
  `0x00 'N' 'G' 'S' 0x01 | nonce (12) | AES-256-GCM(data key, nonce, aad, envelope)`,
  where aad is `"ngp-seal|v1|" + ClientID + "|" + ID` and the envelope holds
  `Name`, `NonUniqueName` and the marshalled `EntitySpecifics`; `Name` and
  `NonUniqueName` are removed from the row. ClientID, ID, DataType, times,
  Version, Deleted, Folder, ParentID, UniquePosition, hashed tags and the
  tag, count and marker items stay readable, and are not authenticated: a
  table writer can still delete rows or change them. Every seal and every
  vault wrap takes a fresh 12-byte nonce from a CSPRNG, never reused under the
  same key, and a 16-byte tag checked before any plaintext byte is used. A row
  without the magic is a pre-lock row and is read as it is only until the
  account's seal pass has finished and the vault records `sealed`; after that
  it fails closed. One shared test vector keeps go-sync and identity from
  drifting.
- **The vault is `vault.json` in identity, with its own master key.** It sits
  on `identity_data`, one entry per account keyed by sync ClientID,
  `{v, wrapped, created, sealed}`, each data key wrapped by `VAULT_MASTER_KEY`
  (`<version>:<64 hex>`) with aad `"ngp-vault|" + ClientID + "|" + v`.
  `VAULT_MASTER_KEY` is in identity's environment only: never in go-sync's,
  never committed, and different from `SYNC_JWT_SECRET`, `SYNC_ADMIN_SECRET`
  and `VAULT_INTERNAL_SECRET`. Creating it is part of Or's deploy step, and
  the runbook tells Or to back it up and `vault.json`, apart from each other:
  losing either loses every account's synced data on the server.
- **One data key per account, ever.** The first unwrap and `/vault/create`
  share one check-then-insert under the vault's mutex, and a key is returned
  only after the save that holds it has succeeded, so two racing callers end
  with one stored key. An unwrap that loses the race reads the stored key; a
  create that loses answers 409 with an empty body.
- **No key is made for a partition that already holds a sealed row.** An
  account with sealed rows is not assumed to have an entry: a lost or older
  `vault.json` breaks that. Before either creator makes a key, identity probes
  the account's partition for a row whose `Specifics` begins with the magic.
  If one is there and the entry is missing, `/vault/unwrap` and
  `/vault/create` answer 503 for that ClientID, write no entry and return no
  key, and identity logs it as sealed without a key. The sync request writes
  nothing and marks nothing, and restoring `vault.json` from its backup still
  opens the sealed rows. A probe that fails or runs past 20 seconds answers
  503 too, and go-sync waits 25 seconds for `/vault/unwrap` and
  `/vault/create` (ADR 0012).
- **The master key is versioned for rotation.** Each entry records the version
  that wrapped it. Rotation sets the new key and `VAULT_MASTER_KEY_OLD`, and
  identity re-wraps at start; it never touches or wipes synced data. **Cloud
  KMS is the later upgrade**, adopted by the same re-wrap, as its own issue
  when Or wants it.
- **The unwrap contract.** go-sync asks `POST identity:8302/vault/unwrap`, on
  a listener that is only on the compose network (not published, not proxied
  by Caddy), with `Bearer VAULT_INTERNAL_SECRET` and the request's own access
  token. Identity unwraps only after every check passes, in order: 405 not
  POST; 401 `internal`; 400 bad body; 401 `token` (signature, expiry,
  audience, subject); 403 `account` (no user record, a deleted account); 403
  `device` (the token's `dev` names no device of the account); 403 `legacy`
  (below); 503 vault not configured or entry unreadable, or no entry and the
  partition already holds a sealed row (below). go-sync turns 401 and
  403 into a 401 to the device, and 503 or no answer into a 503, and never
  writes an unsealed row. The same listener answers `POST /vault/sealed`,
  which records that the account's seal pass has finished, returns no key and
  never unwraps one; it takes either `VAULT_INTERNAL_SECRET` with a token and
  unwrap's checks (go-sync's sync pass) or `SYNC_ADMIN_SECRET` with a ClientID
  (the operator's `seal-idle`), and
  `POST /vault/create`, which is authorized by `SYNC_ADMIN_SECRET`, never by
  `VAULT_INTERNAL_SECRET`, because it mints a key with no user token.
- **go-sync's admin listener answers three routes.** ADR 0008 says the `:8296`
  listener answers only `POST /admin/account/delete`. This record replaces
  that clause: it also answers `POST /admin/vault/forget` and
  `POST /admin/vault/seal-idle`, and nothing else. The rest of ADR 0008's
  rules for that listener hold for all three routes.
- **Sealing cannot be turned off in production.** `NGP_SEAL=off` exists for the
  test profile only, and a test fails if the production `gosync` service
  names it.
- **Keys live in go-sync's memory only, for at most 15 minutes.** Cached by
  SHA-256 of the token, for the smaller of 900 seconds and the token's
  remaining life; never in Redis, DynamoDB, a file or a log. They are dropped
  when a device is removed (`POST /admin/vault/forget` from identity) or the
  account is wiped.
- **Access tokens carry `dev`, the device's ID** (the refresh-token hash).
  Removing a device ends its sync at once when its token carries `dev`.
- **Tokens without `dev` work until they expire, and are refused 90 days after
  cutover.** `cutover` is when `vault.json` was first created; it is written
  once and kept by every save, rotation included, and a file without a real
  `cutover` does not start the vault. A token without `dev` issued after
  cutover is refused at once.
- **Rows from before the lock are sealed from the account's next sync**, in a
  background pass with the key go-sync already holds, by conditional update,
  without bumping `Version` or `Mtime`. A failed update leaves the row as it
  was. Accounts that never sync again are sealed by an operator step
  (`POST /admin/vault/seal-idle` calling `POST /vault/create`), which creates a
  key only for an account with no entry and **never opens an existing key**.
- **`sealed` is set only after one complete walk finds no row without the
  magic.** A walk follows `LastEvaluatedKey` until the partition ends; a page
  with no unsealed row, or a fresh query from the start, does not end it. The
  sync pass then calls `/vault/sealed` with its token. `seal-idle` does the
  same with `SYNC_ADMIN_SECRET`; it never needs a user token and never opens a
  key to mark.
- **`seal-idle` finishes what it starts while it holds the key.** For an
  account with no entry, the key `/vault/create` returns is held for at most
  15 minutes; `seal-idle` seals and walks again, as the sync pass does, until
  one complete walk is clean, then marks, and drops the key on every exit. An
  account with no unsealed row left is marked with no key at all, so a failed
  mark is retried by the next run. An account whose entry exists and which
  still has unsealed rows (including one whose 15 minutes ran out) is not
  sealed by `seal-idle`, since that needs its existing key, which it never
  opens; it is counted, logged, and finished by its own next sync, which is
  the only thing that finishes it. **Any partition that already holds a row
  with the magic** is never given `/vault/create`: `seal-idle` seals nothing
  in it and marks nothing unless its walk found no row without the magic. One
  whose rows all carry the magic and which has no entry is reported as sealed
  without a key. One with both kinds of row is reported as partly sealed,
  since go-sync cannot tell a missing entry from a present one without a call
  that mints or marks; identity refuses the missing-entry case itself, and
  the runbook has the operator look the ClientID up in `vault.json`. The fix
  for a missing entry is restoring `vault.json` from backup, never a new
  key.
- **go-sync's `sealed` mark is per account and only goes from false to
  true.** On a 204 from `/vault/sealed`, or an unwrap that returns
  `sealed: true`, go-sync records the ClientID as sealed for every token of
  that account. A later unwrap that read `false`, or a lost 204, never sets
  it back; `/vault/sealed` never clears the vault's mark, so the retry just
  sends it again. Only go-sync's wipe handler removes it, as its own step
  beside `Forget`; `Forget` on device removal leaves it, and identity's vault
  destroy, which comes after the wipe, does not call go-sync. A person who
  deletes their account and signs in again has the same ClientID, so the wipe
  must clear it.
- **The web viewer lists 200 matches to a page.** It uses the counts'
  base-table `Query` with no `Limit`, filtered to the page's kind, and follows
  `LastEvaluatedKey` until 200 matches are collected or the partition ends.
  The next page resumes after the last row listed, by its `ClientID` and
  `ID` (both projected), not at the response's `LastEvaluatedKey`. The counts
  walk the partition to its end too (the viewer issue removes `SyncSummary`'s
  60-page cap), so a page agrees with the count. Every walk in one identity
  request, counts and lists, stops at a 5-second deadline, so one partition
  cannot hold identity, which also serves unwrap, in a single request. A list
  cut short resumes from where it stopped; a count cut short is shown as
  incomplete, never as a total.
- **Brave-style tokens are refused (401) while sealing is on.** They belong to
  no NGP account, so there is no data key for their rows, and unsealed their
  contents and titles would be readable in a table leak.
- **Account deletion destroys the data key after the wipe, before the
  record.** The order is: revoke devices, wipe through go-sync, destroy the
  vault entry, delete the account record. Destroying an account with no entry
  succeeds and changes nothing, so ADR 0008's retry after a failed record save
  still reaches the record delete. A failed destroy of an entry that exists
  answers 500 and a retry is safe. This extends ADR 0008's order.
- **The web viewer shows four kinds, read-only.** Bookmarks, history, open
  tabs and the reading list, at `id.ngp.one/account/data`, inside identity,
  for a live web sign-in (#25's record), reading the vault directly and never
  through `/vault/unwrap`. **Passwords and payment data never appear on the
  web viewer.** A stolen web sign-in still exposes history and open-tab URLs,
  which often carry reset links, OAuth codes and session ids. Passwords on the
  web are a possible later opt-in behind an extra step, Or's to decide, not
  designed now.
- **The passkey lock is opt-in, and the devices encrypt under it.** The
  account key is made on the device and stored on the server only in
  envelopes opened by a passkey's PRF output or by a recovery key shown once.
  A new device or browser asks for the passkey after X sign-in. Turning it on
  or off resets the account's server data and uploads it again. Only data
  under the passkey lock may ever be called end-to-end encrypted, and only in
  words Or approves when it ships; the privacy page must then say so. The
  draft sentences on #27 are not approved copy.
- **Web unlock under the passkey lock is inside NGP's trust boundary.** The
  in-page decryption on id.ngp.one runs script identity serves, which receives
  the PRF output and the account key, so a changed deploy could read what is
  opened there. Only NGP Browser and NGP Phone can support "NGP can't read
  it"; no wording may claim it for the web viewer unless a later design moves
  decryption out of server-supplied script. The server-side data key is never
  sent to the page.
- **Two proofs come before the passkey lock is designed in detail**, in
  ngp-browser: that History sync can stay on under a custom passphrase in the
  fork, and that the fork can use an `ngp.one` passkey with PRF through iCloud
  Keychain.

## What this rules out

- **Devices sealing for every account** (gate 1, option 1): it needs a browser
  and a phone release before anything is locked, and shipped ngp.31 browsers
  would stop syncing until updated.
- **The server lock alone, for good** (gate 1, option 2): the passkey lock
  could not be built on it without the device work anyway, plus a wipe and
  re-upload.
- **A separate vault service** (gate 2, option 2): a fourth container on the
  1 GB VM and a second internal contract, with the same disk-copy exposure;
  a compromised identity can mint sign-ins and ask it for any key.
- **Cloud KMS now** (gate 2, option 3): a new service-account credential, Or's
  `gcloud` setup, a monthly cost, and sync stopping whenever KMS is
  unreachable. It stays open as the later upgrade.
- **Passwords, payment data or everything synced on the web** (gate 3,
  options 2 and 3): a stolen web sign-in cookie would expose them.
- **A vault keyed by X id with entries made at sign-in:** the operator's
  sealing step could not ask for a key by the only name go-sync knows, the
  ClientID.
- **Destroying the key before the wipe:** a failed wipe would leave rows no
  key opens.
- **Refusing tokens without `dev` from day one:** every shipped browser would
  stop syncing until linked again.
- **Changing the keystore key or how the browser encrypts passwords:** it
  would break every linked browser.
- **A protobuf library in identity:** a new dependency in a
  standard-library-only service, for four small messages.

## What would make this worth revisiting

- A live break-in or a full VM disk copy becomes a threat Or wants covered by
  default: then Cloud KMS (which leaves a disk copy holding only ciphertext),
  or device sealing for everyone.
- Shipped browsers can all renew their tokens and enter a key: then device
  sealing for everyone costs no broken sync.
- Something of Or's still syncs with a Brave seed: then refusing Brave-style
  tokens is the wrong call.
- The ngp-browser spikes fail: then the passkey lock's shape changes, or Or
  decides it may drop history.
- Or decides passwords should be on the web behind an extra step.
