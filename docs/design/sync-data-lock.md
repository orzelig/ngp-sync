# Design: the sync data lock

ngp-sync#27. The decisions are recorded in
[ADR 0010](../adr/0010-synced-data-is-locked-with-keys-in-a-separate-vault.md).
This document holds the detail the build issues are written from.

## Or's picks

Each pick was made at a design gate on #27 by zelig on 2026-12-03, through the
NGP control session (local_55f021d8), under Or's mandate. Control's
requirements that came with each pick are on the issue and are designed to
below.

| Gate | Pick |
|---|---|
| Who locks the data | Server now, devices with the passkey lock |
| Where the vault lives | In identity, with its own master key |
| What the web viewer shows | Bookmarks, history, open tabs, reading list |

## What the default lock is, in plain words

- go-sync encrypts each synced item before it writes it to its table, with a
  key that belongs to that one account (the **data key**).
- The data keys are kept by identity, in a **vault** file on identity's own
  volume. Each one is encrypted by a **master key** that only identity's
  environment holds.
- go-sync gets an account's data key only by showing identity a valid sign-in
  for that account. It keeps the key in memory for at most 15 minutes and
  never stores it.
- **Under the default lock the server holds the keys and can read the data.**
  While a signed-in device syncs, go-sync sees the readable data. The lock
  protects against one thing: a copy of the sync table, of Redis, or of
  identity's volume leaking on its own. A copy of the whole VM disk has the
  master key (in `.env`) and the data together, and is not protected.
- Nothing user-facing changes for the default lock. The privacy page's
  sentence ("it is not end-to-end encrypted: our server holds the keys and can
  read it") and the account page's approved sentence stay exactly as they are
  and stay true. The default lock adds no sentence anywhere: no page, test or
  README says "locked", "at rest" or anything that reads as a claim that NGP
  cannot read the data.
- A lost device loses nothing, because no key lives on a device. Signing in
  with X on a new device is all it takes, as today. X sign-in stays the only
  required step.
- **NGP Browser and NGP Phone need no change for the default lock.** Their
  work is the passkey lock only.

## What is sealed, and what stays readable

A sealed row keeps go-sync's row shape. The lock covers the contents and
titles, not the bookkeeping:

- **Sealed:** `Specifics` (the item itself), `Name` and `NonUniqueName`
  (titles).
- **Readable in the table:** the account's hashed `ClientID`, the item `ID`,
  `DataType`, times, `Version`, `Deleted`, `Folder`, `ParentID`,
  `UniquePosition`, the hashed tags, and the tag, count and marker items (which
  hold no content). So a table leak still shows how many items of each type an
  account has and when they changed. The account page's counts keep working
  from these.
- **Passwords** are already encrypted by the browser with Chromium's keystore
  key, which go-sync derives from `SYNC_JWT_SECRET` (`KeystoreKeyForClient` in
  `gosync/0001-ngp-jwt-auth.patch`). That stays as it is, because changing it
  would break every linked browser. Password rows are sealed on top like every
  other row.

### The sealed format

In the `Specifics` attribute; `Name` and `NonUniqueName` are removed from the
row.

```
0x00 'N' 'G' 'S' 0x01 | nonce (12 bytes) | AES-256-GCM(data key, nonce, aad, envelope)
aad      = "ngp-seal|v1|" + ClientID + "|" + ID
envelope = flags (1 byte: bit0 Name present, bit1 NonUniqueName present)
           | for each present: uvarint length, bytes
           | the marshalled EntitySpecifics, to the end
```

A marshalled protobuf never starts with `0x00`, so a row whose `Specifics` does
not start with the 5-byte magic is a row from before the lock and is read as it
is. The same test vector (key, nonce, row, sealed bytes) is in go-sync's tests
and identity's tests, so the two implementations cannot drift.

## The vault (identity)

- **File:** `vault.json` beside identity's `DATA_FILE`, on `identity_data`,
  written 0600 by temp file and rename like the store. It holds `cutover` (the
  time the file was first created) and one entry per account, keyed by the
  account's sync ClientID: `{v, wrapped, created}`.
  - `wrapped` = nonce | AES-256-GCM(master key version `v`, data key, aad
    `"ngp-vault|" + ClientID + "|" + v`).
  - A data key is 32 random bytes, created the first time one is asked for with
    a valid sign-in.
- **Master key:** `VAULT_MASTER_KEY=<version>:<64 hex>`, in identity's
  environment only.
  - Identity refuses to start the vault when the key is malformed or equals
    `SYNC_JWT_SECRET`, `SYNC_ADMIN_SECRET` or `VAULT_INTERNAL_SECRET`.
  - With it unset, identity runs as today and the vault endpoint answers 503.
  - `docker-compose.yml` requires it (`${VAULT_MASTER_KEY:?…}`) on `identity`
    and names it nowhere else. `.env.example` names it with no value.
  - It is never committed, and never in go-sync's environment. Creating it on
    the VM is part of Or's deploy step.
- **Rotation:** set the new key as `VAULT_MASTER_KEY=<n+1>:…` and the old one
  as `VAULT_MASTER_KEY_OLD=<n>:…`. At start identity re-wraps every entry not
  on the current version, in one save, then logs that `_OLD` can be removed. An
  entry whose version matches neither key stops identity from starting the
  vault, and nothing is overwritten. Rotation never reads, touches or wipes
  synced data.
- **Cloud KMS is the later upgrade** (gate 2's option 3, not built now): a
  master-key version whose wrap and unwrap are KMS calls, adopted by the same
  re-wrap. It needs a service-account credential and Or's `gcloud`, so it is
  its own issue when Or wants it.
- **Losing the master key or `vault.json` loses every account's synced data on
  the server.** The runbook tells Or to back up both, apart from each other,
  before the first deploy. (Linked devices keep their local copies, and
  re-upload after a reset.)
- **Locking:** the vault has its own mutex, taken last and held across nothing
  else. Order stays `a.mu`, then the store's lock, then the vault's.

## The unwrap contract

Identity serves it on a second listener, `VAULT_ADDR` (default `:8302`), which
answers only the two routes below. Compose does not publish 8302 and the
Caddyfile does not name it. A test fails if either changes (the same test shape
as 8296).

```
POST http://identity:8302/vault/unwrap
Authorization: Bearer <VAULT_INTERNAL_SECRET>
{"token":"<the access token from the sync request>"}

200 {"client_id":"<64 hex>","key":"<base64, 32 bytes>","expires_in":<seconds>}
```

Checks, in this order, each with its answer. Nothing is unwrapped before the
last one passes:

| Check | Answer |
|---|---|
| Not POST | 405 |
| Internal secret missing or wrong (constant-time compare) | 401 `internal` |
| Body over 4 KB or not the JSON above | 400 |
| Token signature, expiry, audience `ngp-sync`, subject `x:<id>` | 401 `token` |
| No user record for that X id (a deleted account) | 403 `account` |
| The token's `dev` names no device of this account (removed) | 403 `device` |
| The token has no `dev`, and it was issued after `cutover` or it is now past `cutover` + 90 days | 403 `legacy` |
| Vault not configured, or the entry cannot be unwrapped | 503 |

- `expires_in` is the smaller of 900 and the token's remaining life.
- Answers carry `Cache-Control: no-store`. Logs name the ClientID and the
  refusal, never a key or a token.
- **`dev`** is a new claim in access tokens: the device's ID, which is the hash
  of its refresh token (`identity/store.go`, ADR 0006). Every token minted from
  now on carries it: `/device/link`, `/token`, the phone's confirmed poll, and
  `/dev/seed`. go-sync ignores it.
- **Tokens from before the lock carry no `dev`.** They keep working until they
  expire (at most 90 days), because the shipped browser holds one static token
  and cannot renew it. 90 days after `cutover` they are refused outright.
- **The deleted-at rule** (ADR 0008, from #24) is enforced before the vault is
  ever asked: go-sync's `DeletedAccount` check runs first and answers 401 to a
  token issued before the deletion. Identity adds its own check, the missing
  user record.

```
POST http://identity:8302/vault/create        (the operator's sealing step only)
Authorization: Bearer <VAULT_INTERNAL_SECRET>
{"client_id":"<64 hex>"}

201 {"key":"…"}   the ClientID belongs to a user record and had no entry: one is created
409               an entry already exists: nothing is returned, ever
404               no user record has that ClientID
```

`/vault/create` never opens an existing key. It can only make a key for an
account whose rows are all still unsealed.

## go-sync: `gosync/0003-ngp-seal.patch`

A new patch after `0002`, with its code in new files, not extending
`datastore.Datastore` (the convention from #24).

- **Getting the key.** A middleware, `NGPVault`, runs in `SyncRouter` after
  `Auth`, `DeletedAccount` and `DisabledChain`. It looks the request's token up
  in an in-memory cache and, on a miss, calls `/vault/unwrap`.
  - Identity answering 401 or 403 becomes a 401 to the device.
  - Identity unreachable, or answering 5xx, becomes a 503. Nothing is read or
    written.
  - **Brave-style tokens are refused (401) while sealing is on.** They belong
    to no NGP account, so there is no key to seal their rows with, and leaving
    them unsealed would break "a table leak shows only ciphertext". NGP Browser
    and NGP Phone only ever send NGP tokens. If anything of Or's still syncs
    with a Brave seed, this is the decision to revisit.
- **The key cache.** A map in go-sync's memory, by SHA-256 of the token:
  `{ClientID, key, expires}`.
  - An entry lives `expires_in` seconds, never more than 15 minutes. A sweep
    each minute zeroes and drops expired entries.
  - It is never written to Redis, DynamoDB, a file or a log.
  - `Forget(ClientID)` zeroes and drops every entry of an account.
- **Sealing and opening.** A wrapper around the datastore (`ngpseal.Wrap`, one
  line in `server.go`) seals in `InsertSyncEntity`,
  `InsertSyncEntitiesWithServerTags` and `UpdateSyncEntity`, and opens in
  `GetUpdatesForType`. It seals a copy, so the caller's entity is unchanged.
  - With no key in the request's context it returns an error. It never writes
    an unsealed row.
  - A row with the magic that does not open fails the request with a 500 and a
    log line naming ClientID and ID. It is never served as it is.
- **Sealing rows from before the lock.** After a request is served, go-sync
  starts one background pass for that account, with the key it already holds.
  - It queries the partition for rows that have `Specifics` not beginning with
    the magic, 200 at a time, and seals each with a conditional update
    (`Version` and `Mtime` unchanged since it was read). `Version` and `Mtime`
    are not bumped, so no device downloads anything again.
  - A row that changed in between is skipped, since the commit that changed it
    sealed it. A failed update leaves the row exactly as it was.
  - The pass repeats until a query finds none, or until the key lapses. One
    pass per account at a time. An account found fully sealed is remembered in
    memory, so it is not queried again until a restart.
- **Admin routes, on `:8296` with `SYNC_ADMIN_SECRET`** (the listener from
  #24; this adds two routes to its one):
  - `POST /admin/vault/forget` with `{"account_id":"x:<xid>"}` calls `Forget`.
    Identity calls it after removing a device and after "remove all". If the
    call fails the removal still stands, and the key lapses within 15 minutes;
    the removed device's next unwrap is refused in any case.
  - `POST /admin/vault/seal-idle`, run by the operator, scans the table for
    accounts that still have unsealed rows. For each it asks `/vault/create`:
    on 201 it seals that account's rows and drops the key; on 409 it skips the
    account (its next sync finishes the job); on 404 it reports the partition
    as an orphan. It answers with the counts of each.
  - The wipe from #24 also calls `Forget` for the wiped account.
- **Configuration.** `VAULT_URL=http://identity:8302` and
  `VAULT_INTERNAL_SECRET` on `gosync`, both required by compose.
  - go-sync does not start without them unless `NGP_SEAL=off` is set, which the
    `gosync-test` profile uses for the existing suites.
  - go-sync does not start when `VAULT_MASTER_KEY` is in its environment.
  - `VAULT_INTERNAL_SECRET` must differ from `SYNC_JWT_SECRET` and
    `SYNC_ADMIN_SECRET`.
- **What changes for sync:** it now needs identity to be up (one call per token
  per 15 minutes). Removing a device stops that device's sync at once when its
  token carries `dev`, not at token expiry.

## Account deletion (#24)

`POST /account/delete` keeps its order and gains one step: revoke devices, wipe
through go-sync, then **destroy the account's vault entry**, then delete the
account record.

- The wipe drops go-sync's cached keys for the account.
- If destroying the entry fails, the answer is 500, the record stays, and a
  retry is safe (the wipe is idempotent).
- After it, any copy of that account's sealed rows left anywhere (a table
  backup, a disk snapshot older than the vault file) cannot be opened, because
  the only key that opened them is gone. A snapshot that holds both the old
  `vault.json` and the master key can still open them. The runbook says so,
  next to #24's note on backups.
- A new X sign-in afterwards gets a new data key on its first sync.
- The key is destroyed after the wipe, not before. If it went first and the
  wipe then failed, a person who linked a device again instead of retrying
  would have rows no key opens.

## Web sign-ins (#25) and the web viewer

- **A web session never goes through `/vault/unwrap`.** The viewer runs inside
  identity and asks the vault directly, only after the request's session is
  checked. Once #25 lands, that check includes the sign-in's server record, so
  removing a web sign-in closes the viewer on that browser's next request. The
  viewer issue waits for #25 for this reason: today's cookie cannot be removed.
- **Pages**, in a new `identity/viewer.go` with `registerViewerRoutes`:
  `GET /account/data` (the four kinds with their counts) and
  `GET /account/data/bookmarks`, `/history`, `/tabs`, `/reading-list`. They are
  read-only: GET only, no forms.
- **Reading.** Identity reads the sync table read-only, as it does for the
  counts (`identity/dynamo.go`): the type's keys from
  `ClientIDDataTypeMtimeIndex`, then the rows, 200 to a page. It opens sealed
  rows with the account's data key and reads unsealed rows as they are. go-sync
  stays the only writer (ADR 0008).
- **Decoding.** Identity stays standard-library only. A small protobuf wire
  reader (`identity/pbwire.go`) reads just the fields the pages show, with
  field numbers taken from go-sync's `schema/protobuf/sync_pb/*.proto` at
  `GO_SYNC_REF` and cited beside each.
- **Only the four kinds are ever decoded:** bookmarks (32904), history
  (963985), open tabs (50119), reading list (411028). Passwords, payment
  methods, addresses and every other type are never opened by the viewer. A
  test seeds a password row and a payment row and fails if any byte of their
  contents appears in any viewer response.
- **Limits a person will see:** go-sync keeps history for 14 days, so that is
  what the history page shows. A row that does not open, or whose contents the
  browser itself encrypted, is counted as "could not be shown" and never
  printed raw.
- **Safety of the pages:** `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, a `Content-Security-Policy` with no script,
  `html/template` escaping, and a link only for `http` and `https` URLs
  (anything else is shown as text).
- **Wording.** The privacy page says "Your account page shows what’s synced".
  Showing the contents needs a new sentence there and copy on the pages, both
  Or's to give or approve in the viewer's pull request. No sentence may read as
  a claim that NGP cannot read the data.
- **Passwords and payment data never appear on the web viewer**, so a stolen
  web sign-in cannot expose them. **Passwords on the web** are a possible later
  opt-in behind an extra step. It is Or's decision, not designed or built now.

## The optional passkey lock (opt-in, ships later)

Designed here to the level of its contracts. It gets its own design pass when
Or schedules it, because two things have to be proven in ngp-browser first
(below).

- **What it is.** For an account that turns it on, the devices encrypt
  everything before upload, with Chromium's own encrypted format (the
  custom-passphrase mode the fork currently hides), using an **account key**
  made on the device. The server stores only ciphertext and never has the
  account key. Only for these accounts is the data end-to-end encrypted, and
  only then may any text say so.
- **The passkey also locks the key.** The account key is stored on the server
  only inside **envelopes**, each one the account key encrypted by a secret the
  server never sees:
  - one envelope per passkey, encrypted with a key derived from that passkey's
    WebAuthn PRF output;
  - one envelope encrypted with the **recovery key**, 32 random bytes shown to
    the person once, when they turn the lock on, and never sent to the server.

  The envelopes and the passkeys' public keys live in the vault file, beside
  the account's entry.
- **A new device or browser asks for the passkey.** After X sign-in it fetches
  the envelopes, runs the passkey, opens the account key and starts syncing.
  Without the passkey or the recovery key it gets ciphertext only
  (`SyncClient.LINE_LOCKED` on the phone).
- **Passkeys are backed up by Apple or Google** (iCloud Keychain, Google
  Password Manager), so a lost device loses nothing as long as one passkey or
  the recovery key survives. If every passkey and the recovery key are lost,
  the server copy cannot be opened by anyone. The way back is a reset: a device
  that still has the data locally uploads it again.
- **Turning it on** is the per-account wipe and re-upload named at the first
  gate: the device that turns it on makes the key, the passkey and the recovery
  key, then the account's server data is reset and uploaded again encrypted.
  Other devices are asked for the passkey. Turning it off is the same reset,
  uploading readable data again.
- **On the web,** the data opens only with the passkey on that computer: the
  viewer page fetches ciphertext and the envelope and decrypts in the page. The
  server-side viewer shows nothing for such an account.
- **The server lock stays underneath.** go-sync still seals what it is given.
  For these accounts it adds nothing a person relies on.
- **What stays visible to NGP even then:** how many items of each type, their
  sizes and when they changed. Or should have this in front of them when
  approving the words.
- **To prove first, in ngp-browser** (spikes, before the passkey lock is
  designed in detail):
  1. Chromium turns History sync off when everything is encrypted with a
     passphrase. Show the fork can keep it on, or Or decides whether the
     passkey lock may drop history.
  2. NGP Browser on macOS can use a passkey with the PRF extension for
     `ngp.one` (iCloud Keychain needs the right signing entitlements in a
     Chromium fork).

### Its wording is a draft

The request that opened #27 gave three sentences for the passkey lock. They
are **Or's draft, not approved copy**, and are quoted here once, for the
record:

> "Your passkey also locks the key, so your data is end-to-end and even NGP
> can't read it."
>
> "A new device or browser asks for the passkey."
>
> "Passkeys are backed up by Apple or Google, and a recovery key is saved too,
> so a lost device loses nothing."

When the passkey lock ships, Or approves the exact words, and the privacy page
must then say that data under the passkey lock is end-to-end encrypted and NGP
can't read it. That pull request changes the test "privacy.html: sync is not
end-to-end encrypted, and says so once" in `site/index.test.js`, and retires
the design-memory rule that sync is never end-to-end encrypted. Until that pull
request, no text hints at it, and the default lock never does.

## How this relates to signing in, #24 and #25

- **Signing in** is unchanged: X, then the device-link flow (ADR 0005, 0006).
  Browser codes still get a token at once and phone codes are still confirmed
  first. Tokens gain `dev`.
- **#24 (delete my account)** must merge first. The vault issue adds the
  destroy step to its flow, and the go-sync patch builds on its `0002` patch,
  its admin listener and its deletion marker.
- **#25 (web sign-ins)** is not needed for sealing. It is needed for the
  viewer. Deleting an account already removes every sign-in record under #25's
  own requirement.
- **Removing a device** now ends its sync at once for tokens that carry `dev`.
  The privacy page's "a removed device keeps access until its current token
  expires" stays true for tokens from before the lock, and afterwards says more
  than is true rather than less. Rewording it is Or's choice, offered in the
  vault issue's pull request, not made by the crew.
- **The passkey lock** keeps X sign-in as the first step; the passkey is asked
  for after it, only on accounts that turned the lock on. Deleting such an
  account destroys its envelopes with its vault entry.

## The issues, in build order

Filed in ngp-sync, each `blocked` on what it waits for. Each carries its own
acceptance criteria and Expected paths.

1. **#27, this issue:** this document and ADR 0010. No dependencies.
2. **[#29](https://github.com/orzelig/ngp-sync/issues/29), key vault in
   identity:** the vault file, master key and rotation, `/vault/unwrap` and
   `/vault/create` on `:8302`, the `dev` claim, the destroy step in account
   deletion, the runbook. Waits for #27 and #24.
3. **[#30](https://github.com/orzelig/ngp-sync/issues/30), go-sync seals synced
   data:** `0003-ngp-seal.patch`, the key cache, sealing of old rows, the two
   admin routes, identity's forget call. Waits for #29.
4. **[#31](https://github.com/orzelig/ngp-sync/issues/31), web viewer:** the
   four read-only pages at id.ngp.one and the privacy sentence. Waits for #30
   and #25.
5. **[#32](https://github.com/orzelig/ngp-sync/issues/32), passkey lock, server
   side (design first):** envelopes, passkey registration, the reset, the
   in-page viewer, the privacy wording. Waits for #30, #31 and the two browser
   spikes. It needs its own design pass, so a person moves it to Design when Or
   schedules it.

A person or the board places #29, #30 and #31 in Build; their Dependencies
sections hold them until what they wait for has shipped.

For a person to file, since the crew gets 403 on both repositories (texts
below):

6. **orzelig/ngp-browser:** two spikes. Can start now.
7. **orzelig/ngp-browser:** passkey lock, sync encryption and unlock. Waits for
   5 and 6.
8. **orzelig/ngp-phone:** passkey lock, sync client unlock. Waits for 5.

Nothing in ngp-browser or ngp-phone is needed before the default lock ships.

### Issue 6, for orzelig/ngp-browser

> **Title:** Spikes for the passkey lock: History sync under a custom
> passphrase, and an ngp.one passkey with PRF
>
> **Outcome:** Two written results that decide whether the passkey lock
> (orzelig/ngp-sync#32, designed in orzelig/ngp-sync
> `docs/design/sync-data-lock.md`) can be built in NGP Browser as designed.
>
> **Acceptance criteria**
> - (a) A written result, with a build that shows it, on whether History sync
>   can stay on under a custom passphrase in the fork. Chromium turns History
>   sync off when everything is encrypted with a passphrase; if the fork cannot
>   keep it on, the result says what it would take, for Or to decide whether
>   the passkey lock may drop history.
> - (b) A written result on whether the fork can create and use an `ngp.one`
>   passkey with the WebAuthn PRF extension through iCloud Keychain on macOS,
>   and what signing and entitlements it needs.
> - No user-facing change ships from this issue.
>
> **Dependencies:** None. Can start now.

### Issue 7, for orzelig/ngp-browser

> **Title:** Passkey lock: sync encryption and unlock
>
> **Outcome:** For an account that turns the passkey lock on, NGP Browser
> encrypts all synced data before upload with an account key the server never
> has, opened by a passkey or a recovery key. Designed in orzelig/ngp-sync
> `docs/design/sync-data-lock.md`; the server side is orzelig/ngp-sync#32.
>
> **Acceptance criteria**
> - Turning the lock on makes the account key, a passkey and a recovery key
>   shown once, and uploads everything encrypted after the account's server
>   data is reset.
> - A second browser asks for the passkey after X sign-in, and syncs only after
>   it.
> - The recovery key unlocks without a passkey.
> - Turning the lock off uploads readable data again.
> - With the lock off, nothing changes from today.
> - No text mentions end-to-end encryption except Or's approved words.
>
> **Dependencies:** orzelig/ngp-sync#32, and issue 6's two results.

### Issue 8, for orzelig/ngp-phone

> **Title:** Passkey lock: sync client unlock
>
> **Outcome:** NGP Phone reads synced data for an account with the passkey lock
> on, after the passkey or the recovery key opens the account key. Designed in
> orzelig/ngp-sync `docs/design/sync-data-lock.md`; the server side is
> orzelig/ngp-sync#32.
>
> **Acceptance criteria**
> - For an account with the lock on, the phone shows `SyncClient.LINE_LOCKED`
>   until the passkey (Android Credential Manager, `ngp.one`) or the recovery
>   key opens the account key, then reads the four kinds (bookmarks, history,
>   open tabs, reading list) as today.
> - The account key is kept in the Android Keystore and removed on sign-out.
> - For an account with the lock off, nothing changes.
> - No text mentions end-to-end encryption except Or's approved words.
>
> **Dependencies:** orzelig/ngp-sync#32.

## What this deliberately does not do

- No Cloud KMS, no separate vault service (gate 2).
- No change to the keystore key or to how passwords are encrypted by the
  browser.
- No protection against a live break-in on the VM or a full disk copy. Both can
  read the data under the default lock.
- No passwords, payment data or any fifth kind in the viewer.
- No user-facing sentence about the default lock.

## Alternatives not taken

- **Sealing in the browser for everyone** (gate 1, option 1): not picked; it
  needs releases of both apps before anything is locked, and shipped ngp.31
  browsers would stop syncing until updated.
- **Server lock only, for good** (gate 1, option 2): the passkey lock could not
  be built on it without all of the device work later anyway.
- **A separate vault service** (gate 2, option 2): a fourth container on the
  1 GB VM and a second internal contract, with the same disk-copy exposure,
  and a compromised identity could still ask it for keys.
- **A vault keyed by X id with an entry made at sign-in:** the operator's
  sealing step could not ask for a key by the only name go-sync knows, the
  ClientID.
- **Destroying the key before the wipe:** a failed wipe would leave rows no key
  opens.
- **Refusing tokens without `dev` from day one:** every shipped browser would
  stop syncing until linked again.
- **A protobuf library in identity:** a new dependency in a
  standard-library-only service, for four small messages.

## Migration

For the build issues, not this one:

- Or adds `VAULT_MASTER_KEY` and `VAULT_INTERNAL_SECRET` to the VM's `.env`
  and backs up the master key and `vault.json`, apart from each other, before
  deploying.
- Existing rows are sealed in place with no loss and no re-download. A failed
  step leaves rows as they were.
- Rolling go-sync back to a build without `0003` after rows are sealed would
  serve sealed bytes to devices as broken items, so the runbook forbids it and
  says how to check for sealed rows first.

## Contract impact

None from this document. The build issues add: the `dev` claim in access
tokens (additive; go-sync and the apps ignore it), `/vault/unwrap` and
`/vault/create` on identity `:8302`, two admin routes on go-sync `:8296`, the
sealed row format, and 401 for Brave-style tokens. `POST /account/delete` gains
a step and a 500 case.

## Tests the build issues carry

Each build issue carries its own tests, including control's list: one test per
refusal in the unwrap table, crypto-erase on delete, and that go-sync's
environment holds no master key. Beside them: the shared sealing test vector in
both go-sync and identity, that port 8302 is neither published nor proxied,
and that no viewer response contains any byte of a seeded password or payment
row.
