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
  identity's volume leaking on its own. For what a copy of the table still
  shows readable, see "What is sealed, and what stays readable" below. A copy
  of the whole VM disk has the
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
- **What a copy of the table still shows readable.** Only the rows sealed so
  far show ciphertext for their contents and titles. This list is the same,
  item for item, as the one in `docs/runbooks/key-vault.md`, "go-sync and the
  sealed rows". Change both together.
  - **Rows not sealed yet.** An account's rows from before the lock stay
    readable until its next sync's pass seals them. So do the rows of the
    partitions `seal-idle` leaves:
    - `skipped`: it has a key and unsealed rows.
    - `unsealed`: 15 minutes were not enough.
    - `partly_sealed`.
    - `orphans`: no account owns the partition, for example a Brave-style
      token's. Nothing ever seals it.
  - **The `ClientID`** of every row. It is
    `hex(sha256("ngp-client-id|x:" + X id))`, with no salt. Anyone who knows or
    guesses an X id can compute it and find that account's partition.
  - **The client-tag hashes**, in the rows and in the `Client#` tag items: an
    unsalted SHA-1 of inputs that can often be guessed.
  - **The bookkeeping of every row**, sealed or not: the item `ID`,
    `DataType`, times, `Version`, `Deleted`, `Folder`, `ParentID`,
    `UniquePosition`, the originator IDs and the server-defined tags. Also
    the tag, count and marker items.

  So a table leak still shows how many items of each type an account has and
  when they changed. The account page's counts keep working from these.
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

- **Nonce.** Every seal takes a fresh 12-byte nonce from a CSPRNG
  (`crypto/rand`), never derived from ClientID, ID, Version or a counter, and
  never reused under the same data key: an update of an item is a new seal with
  a new nonce. A repeated nonce under one key lets someone holding only the
  table recover plaintext and forge rows, so the implementation has no code
  path that reuses or chooses a nonce any other way. (Random 96-bit nonces stay
  well inside GCM's bound for the number of rows one account writes.)
- **Tag.** The GCM tag is the full 16 bytes, at the end of the ciphertext. It is
  checked before any byte of the envelope is used; a row whose tag does not
  check is never partly parsed or served.

A marshalled protobuf never starts with `0x00`, so a row whose `Specifics` does
not start with the 5-byte magic is a row from before the lock. It is read as it
is **only until the account's seal pass has finished** (below): after that,
the vault entry records `sealed`, and a row without the magic fails closed like
a row that does not open. Otherwise anyone who can write the table could
replace a sealed value with ordinary protobuf and every device would merge it.
(DynamoDB on the `backend` network does not authenticate its callers.)

The seal protects the contents and binds each one to its account and item
(the aad), so a sealed value moved to another row does not open. It does not
authenticate the readable bookkeeping: someone who can write the table can
still delete rows or change `Deleted`, `ParentID`, `UniquePosition` or the
times. The lock is about who can read the contents, not about who can write
the table.

The same test vector (key, nonce, row, sealed bytes) is in go-sync's tests
and identity's tests, so the two implementations cannot drift. The vector's
fixed nonce exists only in the test; production code takes no nonce as input.

## The vault (identity)

- **File:** `vault.json` beside identity's `DATA_FILE`, on `identity_data`,
  written 0600 by temp file and rename like the store. It holds `cutover` (the
  time the file was first created) and one entry per account, keyed by the
  account's sync ClientID: `{v, wrapped, created, sealed}`.
  - `wrapped` = nonce | AES-256-GCM(master key version `v`, data key, aad
    `"ngp-vault|" + ClientID + "|" + v`). Each wrap, including every re-wrap at
    rotation, takes a fresh 12-byte nonce from a CSPRNG, never reused under the
    same master-key version, and a 16-byte tag that is checked before the data
    key is used.
  - A data key is 32 random bytes, created the first time one is asked for with
    a valid sign-in (see "Creating a data key" below).
  - `sealed` is the time go-sync reported that the account has no row left
    without the magic (`POST /vault/sealed`, below), either from the
    account's own seal pass or from the operator's `seal-idle`; empty until
    then. It is
    kept in the vault, not the sync table, because a table writer could delete
    a marker kept there.
- **`cutover` is written once.** It is set when the file is first created and
  is copied unchanged by every later save, rotation included. A `vault.json`
  whose `cutover` is missing, zero or in the future stops identity from
  starting the vault (the endpoints answer 503, nothing is overwritten), since
  a zero `cutover` would make every token without `dev` look issued after it
  and refuse every shipped browser at once.
- **Creating a data key.** There are two creators, the first unwrap for an
  account and `POST /vault/create`. Both run one check-then-insert under the
  vault's mutex: look the ClientID up; if an entry exists, unwrap and use it
  (unwrap) or answer 409 (create); if none, make the key, wrap it, and save the
  file. The key is returned only after the save has renamed into place; if the
  save fails the entry is dropped from memory and the answer is 503, so no row
  is ever sealed with a key the vault does not hold. Two racing callers
  therefore always end with one stored key. What the loser gets depends on
  which route it came by: an unwrap that loses reads the stored key; a create
  that loses answers 409 with an empty body, and never receives the key.
- **No key is ever made for a partition that already holds a sealed row.**
  Before either creator makes a key for a ClientID with no entry, identity
  probes the account's partition in the sync table, which it already reads
  for the counts (`identity/dynamo.go`): a base-table `Query` on
  `ClientID = :c` with `FilterExpression` `begins_with(Specifics, :magic)` and
  a projection of `ID` only, following `LastEvaluatedKey` until the first
  match or the end of the partition. If any row starts with the magic, the
  vault has lost that account's entry (`vault.json` lost, or restored from a
  copy older than the entry). Then `/vault/unwrap` and `/vault/create` both
  answer 503 for that ClientID, write no entry and return no key, and identity
  logs the ClientID as **sealed without a key**. A new key would open none of
  those rows, and every row sealed under it would be one the backup cannot
  open; refusing leaves the rows and the file exactly as they were, so
  restoring `vault.json` from its backup still opens them. A probe attempt
  that fails (DynamoDB unreachable or an error) or runs past 20 seconds
  (`vaultProbeTimeout`, a hard bound: a DynamoDB call in flight is abandoned)
  also answers 503 and writes nothing. It keeps, in identity's memory only,
  the last `LastEvaluatedKey` it read in full, and the next request for the
  same ClientID carries on from there, so a partition too big for one attempt
  gets its key after enough retries (ADR 0016). The cursor is safe because
  sealing needs a key and a key needs an entry: it is dropped when an entry
  is made or destroyed for the ClientID, when the probe ends (a sealed row
  found, or the end reached), and by any restart, and an attempt that began
  before an entry was made and destroyed writes nothing back. For the first
  16 minutes after the vault opens (`vaultProbeSettle`, go-sync's 900-second
  key cache plus a minute, which also covers a 15-minute `seal-idle` run), a
  key from before a restart onto an older `vault.json` may still be sealing
  rows, so attempts then start from the beginning and keep nothing. The
  cursor is never in `vault.json`: a restored file would bring back a cursor
  older than the rows it skips. The probe runs before
  the vault's mutex is taken (it is an HTTP call), and the entry is looked up
  again under the mutex before the insert. A sealed row cannot appear in
  between, because sealing needs a key, and a key needs an entry, which the
  second look would find. The vault does not start without the sync table
  configured (`AWS_ENDPOINT`, `TABLE_NAME`), since it cannot probe.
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
- **Locking:** the vault has its own mutex, taken last. It is the critical
  section for every read-modify-save of the file (creating, marking sealed,
  destroying, rotating), and it is held across the save but across no other
  lock and no HTTP call. Order stays `a.mu`, then the store's lock, then the
  vault's.

## The unwrap contract

Identity serves it on a second listener, `VAULT_ADDR` (default `:8302`; compose
sets `identity-backend:8302`, which binds the `backend` network's address only,
a network Caddy is not on: ADR 0018), which answers only the three routes
below. Compose does not publish 8302 and the
Caddyfile does not name it. A test fails if either changes (the same test shape
as 8296).

```
POST http://identity-backend:8302/vault/unwrap
Authorization: Bearer <VAULT_INTERNAL_SECRET>
{"token":"<the access token from the sync request>"}

200 {"client_id":"<64 hex>","key":"<base64, 32 bytes>","expires_in":<seconds>,"sealed":<bool>}
```

`sealed` is true once the entry records that the account's seal pass has
finished; go-sync then refuses rows without the magic.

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
| No entry, and the partition holds a row with the magic, or the probe fails (see "No key is ever made…") | 503, no entry written, no key |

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
POST http://identity-backend:8302/vault/create        (the operator's sealing step only)
Authorization: Bearer <SYNC_ADMIN_SECRET>
{"client_id":"<64 hex>"}

201 {"key":"…"}   the ClientID belongs to a user record and had no entry: one is created
409               an entry already exists: nothing is returned, ever
404               no user record has that ClientID
401               any other bearer, VAULT_INTERNAL_SECRET included
503               no entry, and the partition holds a row with the magic (or the probe failed): no entry, no key
```

- **`/vault/create` is authorized by the operator's admin secret, not by
  `VAULT_INTERNAL_SECRET`.** It mints a key with no user token, so it must not
  be reachable with the secret go-sync's unwrap client attaches to every sync
  request. In go-sync, `POST /admin/vault/seal-idle` forwards the
  `Authorization` header it was itself called with (already checked against
  `SYNC_ADMIN_SECRET`); the unwrap client is built with
  `VAULT_INTERNAL_SECRET` only and has no reference to the admin secret. A
  test calls `/vault/create` with `VAULT_INTERNAL_SECRET` and expects 401 and
  no new entry.
- `/vault/create` never opens an existing key: 409 returns nothing. It makes a
  key only when the ClientID has no entry, which is under the same
  check-then-insert as the first unwrap. It does not assume that an account
  with sealed rows has an entry: a lost or older `vault.json` breaks that. It
  checks, with the probe under "No key is ever made…" above, and answers 503
  with no entry and no key when the partition already holds a row with the
  magic. So neither create nor unwrap can hand out a second key for rows
  already sealed.

```
POST http://identity-backend:8302/vault/sealed        (a seal pass, after a complete walk finds no unsealed row)

Form 1, go-sync's seal pass for a syncing account:
Authorization: Bearer <VAULT_INTERNAL_SECRET>
{"token":"<the access token the pass is running under>"}

Form 2, the operator's seal-idle step:
Authorization: Bearer <SYNC_ADMIN_SECRET>
{"client_id":"<64 hex>"}

204    the entry now records `sealed` (unchanged if it already did)
404 `account`   form 2 only: no user record has that ClientID
404 `entry`     form 2 only: the user record exists but has no entry
400    the body is not the form its bearer calls for
401    any other bearer
```

- The bearer picks the form. With `VAULT_INTERNAL_SECRET` the body must carry
  a token, and the route runs the same checks as `/vault/unwrap`, in the same
  order and with the same answers. With `SYNC_ADMIN_SECRET` the body must
  carry a ClientID, which must belong to a user record and have an entry. A
  body of the other form is 400; nothing is marked.
- Either form then sets `sealed` on the account's entry under the vault's
  mutex. It never clears it. Only account deletion, which removes the entry,
  does.
- **Marking returns no data key and never unwraps one.** Its answers have no
  body. Form 2 exists so that an account that never syncs again is still
  marked, without a user token and without opening its key: `/vault/create`
  on 409 still returns nothing.
- The caller sends it only after one complete walk of the account's partition
  has found no row without the magic (below). Identity cannot check that
  itself; the rule is on the caller, and the tests below hold it there.

## go-sync: `gosync/0003-ngp-seal.patch`

A new patch after `0002`, with its code in new files, not extending
`datastore.Datastore` (the convention from #24).

- **Getting the key.** A middleware, `NGPVault`, runs in `SyncRouter` after
  `Auth`, `DeletedAccount` and `DisabledChain`. It looks the request's token up
  in an in-memory cache and, on a miss, calls `/vault/unwrap`.
  - Identity answering 401 or 403 becomes a 401 to the device.
  - Identity unreachable, or answering 5xx, becomes a 503. Nothing is read or
    written. That includes an account whose partition holds sealed rows and
    whose vault entry is missing: its sync request writes nothing and marks
    nothing, so a restored `vault.json` still opens its rows.
  - go-sync waits 25 seconds for `/vault/unwrap` and `/vault/create`
    (`UnwrapTimeout`), and 10 for `/vault/sealed`. Identity's probe before a
    key is made has 20 (`vaultProbeTimeout`), so 25 stays above it (ADR 0012).
  - **Brave-style tokens are refused (401) while sealing is on.** They belong
    to no NGP account, so there is no key to seal their rows with. Left
    unsealed, their contents and titles would be readable in a table leak,
    which is exactly what the lock exists to prevent (the bookkeeping listed
    under "What stays readable" is readable for every account). NGP Browser
    and NGP Phone only ever send NGP tokens. If anything of Or's still syncs
    with a Brave seed, this is the decision to revisit.
- **The key cache.** A map in go-sync's memory, by SHA-256 of the token:
  `{ClientID, key, expires, sealed}`.
  - An entry lives `expires_in` seconds, never more than 15 minutes. A sweep
    each minute zeroes and drops expired entries.
  - It is never written to Redis, DynamoDB, a file or a log.
  - `Forget(ClientID)` zeroes and drops every entry of an account.
  - **The `sealed` mark is per ClientID and only ever goes from false to
    true.** Beside the token entries, go-sync keeps a set of ClientIDs known to
    be `sealed`. An account is in it once an unwrap returns `sealed: true` or a
    `/vault/sealed` call returns 204. Whether a request is treated as `sealed`
    is that set, not the token entry's own copy: an unwrap that read
    `sealed: false` before the mark and stores its entry after it does not put
    `false` back, and neither does a lost response. Only go-sync's wipe
    handler from #24 removes a ClientID from the set: it removes the
    account's rows, calls `Forget`, and removes the ClientID from the set,
    itself, as its own step. Identity destroys the vault entry afterwards
    (see "Account deletion"); that destroy does not call go-sync. `Forget`
    never touches the set: removing a device calls it, which drops the keys
    and leaves the set alone, since the account is still sealed. A person who
    deletes their account and signs in again gets the same ClientID, so a set
    the wipe left behind would treat the new, unmarked account as sealed and
    start no pass for it. The set
    is memory only; after a restart every unwrap returns the vault's mark
    again.
- **Sealing and opening.** A wrapper around the datastore (`ngpseal.Wrap`, one
  line in `server.go`) seals in `InsertSyncEntity`,
  `InsertSyncEntitiesWithServerTags` and `UpdateSyncEntity`, and opens in
  `GetUpdatesForType`. It seals a copy, so the caller's entity is unchanged.
  - With no key in the request's context it returns an error. It never writes
    an unsealed row.
  - A row with the magic that does not open fails the request with a 500 and a
    log line naming ClientID and ID. It is never served as it is.
  - A row without the magic is served as it is only while the account is not
    yet `sealed`. Once it is, such a row fails the request the same way, with
    a log line saying the magic is missing.
- **Sealing rows from before the lock.** After a request is served, go-sync
  starts one background pass for that account, with the key it already holds.
  - It **walks** the partition: a `Query` on `ClientID`, read a page at a time
    (200 rows to a page), following `LastEvaluatedKey` from one page to the
    next the way `SyncSummary` does (`identity/dynamo.go`), until a response
    comes back with no `LastEvaluatedKey`. A page that holds no row without
    the magic says nothing about the rest of the partition, and a fresh query
    with no start key only reads the sealed prefix again, so neither ends the
    walk.
  - Each row without the magic is sealed with a conditional update (`Version`
    and `Mtime` unchanged since it was read). `Version` and `Mtime` are not
    bumped, so no device downloads anything again.
  - A row that changed in between is skipped, since the commit that changed it
    sealed it. A failed update leaves the row exactly as it was.
  - The pass walks again from the start of the partition until one complete
    walk finds no row without the magic, or until the key lapses. One pass per
    account at a time. A pass the key outlives is not finished: it stops,
    marks nothing, and the next request starts it again.
  - **The mark.** Only after one complete walk, start to end, has found no row
    without the magic, the pass calls `POST /vault/sealed` (form 1) with the
    token it runs under. On 204 it adds the ClientID to the `sealed` set
    above, which covers **every** token of that account, not just its own, so
    no other device's cached `false` and no unwrap that lands later outlives
    the vault's mark. Any other answer, or no answer, leaves the set as it
    was. The vault may still have been marked (a 204 lost on the way back),
    and nothing clears it: the next request's pass walks again and sends
    `/vault/sealed` again, which answers 204 and leaves the existing mark
    unchanged, and the next unwrap for that account returns `sealed: true` in
    any case. From
    then on rows without the magic fail closed for that account, across
    restarts, because the mark is in the vault and every later unwrap returns
    it. An account already `sealed` starts no pass. A new account's first walk
    finds no rows and is marked at once.
  - Until the mark, a row without the magic is read as it is. That is the cost
    of reading pre-lock rows without loss, and it lasts until the walk above
    or `seal-idle` below has marked the account.
- **Admin routes, on `:8296` with `SYNC_ADMIN_SECRET`** (the listener from
  #24). ADR 0008 says that listener answers only `POST /admin/account/delete`;
  this design replaces that clause: it answers that route and the two below,
  and nothing else. Everything else ADR 0008 says about the listener (not
  published, not proxied, its secret's rules, 405/401/400 before anything is
  read) holds for all three.
  - `POST /admin/vault/forget` with `{"account_id":"x:<xid>"}` calls `Forget`.
    Identity calls it after removing a device and after "remove all". If the
    call fails the removal still stands, and the key lapses within 15 minutes;
    the removed device's next unwrap is refused in any case.
  - `POST /admin/vault/seal-idle`, run by the operator, scans the whole table
    (following `LastEvaluatedKey` to its end) for every account partition, and
    walks each partition as the sync pass does. It forwards the operator's own
    `Authorization` header to identity on every call it makes. What it does
    with a partition depends on what that first walk found:
    - **Only rows without the magic** (no row is sealed yet): it asks
      `/vault/create`.
      - **On 201** it does what the sync pass does with the key it now holds:
        it seals the rows it finds without the magic, walks the partition
        again from the start, and repeats until one complete walk finds no
        row without the magic, or until 15 minutes have passed since the 201
        (the same bound as a cached key). A rejected or failed conditional
        update is retried by the next walk of the same run, while the key is
        still held. Only after a clean walk does it call `POST /vault/sealed`
        (form 2, with the ClientID). It drops the key on every exit: after
        the mark, after a failed mark, and when the 15 minutes end with a row
        still unsealed. That last case is counted as "unsealed after a
        failure" and logged with the ClientID and the number of rows left.
        The next run finds an entry and cannot seal those rows without
        opening its key, which it never does, so the account's own next sync
        is the only thing that finishes it. An idle account that hits the
        limit keeps those rows unsealed until it syncs.
      - **On 409** (an entry exists): it skips the account. It cannot seal
        those rows without opening the key, which it never does; the
        account's next sync finishes the job and marks it. The run counts it
        as skipped, so an operator sees it.
      - **On 503** (identity's probe found a sealed row after all, or failed):
        it does nothing else to the partition and counts it as an error.
      - **On 404**: no user record; it reports the partition as an orphan.
    - **Rows with the magic and rows without** (partly sealed): it never calls
      `/vault/create`, seals nothing and marks nothing; the rows and the vault
      file are left exactly as they were. Either the account has an entry and
      its own next sync finishes it (a sync pass the key outlived, or a
      `seal-idle` run whose 15 minutes ran out), or `vault.json` has lost its
      entry and it is **sealed without a key**: a new key would open none of
      its sealed rows, and every row sealed under that key would be one the
      backup cannot open. go-sync cannot tell the two apart without a call
      that mints a key or sets a mark, and it makes neither, so it counts the
      partition as "partly sealed" and logs the ClientID. Identity refuses the
      second kind on its own (503 from `/vault/unwrap` and `/vault/create`,
      logged as sealed without a key), and the runbook has the operator look
      each logged ClientID up in `vault.json`, whose entries are keyed by
      ClientID and readable without the master key: one with no entry is
      sealed without a key, and the way back is to restore `vault.json` from
      its backup.
    - **No row without the magic** (a pass that sealed everything and then
      lost its mark, or an account already marked): it calls
      `POST /vault/sealed` (form 2), which leaves an existing mark unchanged.
      No key is created, opened or held. This branch is reached only by a walk
      that has just found no row without the magic; a key that lapsed with
      rows still unsealed lands in the branches above and is never marked.
      - **404 `entry`**: the partition holds only rows with the magic, and the
        vault has no key for them. It reports the partition as **sealed
        without a key**, logs the ClientID, and does nothing else: it never
        calls `/vault/create` for it and never marks it. The way back is the
        runbook's: restore `vault.json` from its backup. Until then identity
        refuses that account's unwrap with 503, so its syncs write nothing.
      - **404 `account`**: it reports the partition as an orphan.
    - A mark that fails leaves `sealed` unset; the account is counted as
      unmarked and the next run, finding no unsealed row, marks it with no
      key.
    - When a mark returns 204, go-sync adds the ClientID to its `sealed` set,
      as the sync pass does.
    - It answers with the counts of each case: sealed and marked, marked
      only, skipped, partly sealed, unmarked after a failure, unsealed after a
      failure, sealed without a key, errors, and orphans.
  - The wipe from #24 also calls `Forget` for the wiped account, and removes
    the ClientID from the `sealed` set (above).
- **Configuration.** `VAULT_URL=http://identity-backend:8302` and
  `VAULT_INTERNAL_SECRET` on `gosync`, both required by compose.
  - go-sync does not start without them unless `NGP_SEAL=off` is set.
    `NGP_SEAL=off` is for tests only: the `gosync-test` profile sets it for the
    existing suites, and nothing else does. A test fails if the production
    `gosync` service in `docker-compose.yml` names `NGP_SEAL` at all (the same
    shape as the test that 8302 is unpublished). go-sync logs a warning on
    every start with sealing off.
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

- go-sync's wipe handler drops the account's cached keys (`Forget`) and
  removes its ClientID from go-sync's `sealed` set. It does not touch the
  vault. Identity destroys the vault entry next, after the wipe has returned,
  and that destroy makes no call to go-sync.
- **Destroying is idempotent.** Destroying the entry of an account that has
  none succeeds and does not change the file. That is the retry ADR 0008
  already has: the wipe returned 200, the record's save then failed and was
  put back, and the same POST runs again. On that second pass the entry is
  already gone, and the destroy must not stand in the way of the record
  delete.
- If destroying an entry that exists fails (the save fails), the answer is
  500, the record stays, and a retry is safe: the wipe is idempotent, and so
  is the destroy.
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
- **Reading.** Identity reads the sync table read-only with the same query as
  the counts (`SyncSummary` in `identity/dynamo.go`): a base-table `Query` on
  `ClientID = :c`, here with a `FilterExpression` on `DataType` for the page's
  kind and a projection of `ClientID`, `ID`, `DataType`, `Deleted`, `Mtime`,
  `Specifics`, `Name` and `NonUniqueName`. `ClientID` is projected because
  the resume key below is read off the last row listed. Like `SyncSummary` it sets no `Limit`:
  DynamoDB applies `Limit` before the filter, so a limit would count rows of
  every type and could return a short or empty page while the partition still
  holds more of this kind. **A page lists 200 matches** (rows of the page's
  kind that are not `Deleted`): identity keeps following `LastEvaluatedKey`
  until it has collected 200 or the partition ends.
  - **The next page resumes after the 200th row listed, not at the
    response's `LastEvaluatedKey`.** One response can hold more than 200 rows
    of the page's kind, and its `LastEvaluatedKey` is the last row DynamoDB
    read, which can sit past the 200th. The page's "next" link carries the
    base-table key of the last row listed, its `ClientID` and `ID`
    (`gosync/table.json`), and the next page's first `Query` passes that as
    `ExclusiveStartKey`. The `ClientID` in it is checked against the
    session's own before the query runs; a mismatch is 400.
  - **The counts and the lists walk the same rows to the end.**
    `SyncSummary` stops after 60 pages today (`identity/dynamo.go`), so past
    60 pages its counts and a walk to the end of the partition disagree. The
    viewer issue removes that cap: `SyncSummary` follows `LastEvaluatedKey`
    until the partition ends, like the lists and the seal pass, and the counts
    on `/account/data` and the account page both come from it.
    `identity/dynamo.go` is under Human review, so that change waits for Or
    like the rest of the file.
  - **Every walk inside one identity request is bounded by a 5-second
    deadline**, the counts and the lists alike, so one large partition
    cannot keep identity (which also serves unwrap) busy in a single
    request. A walk checks the deadline between Query responses and stops
    after the response it is processing. A list that stops before it has 200
    matches lists what it has, and its "next" link resumes after the last row
    of the last response it processed (every row up to there has been looked
    at); the link is followed by the person, a page at a time. A count that
    stops early is never shown as if it were complete: the page says the
    counts are incomplete, with no number presented as the total, so the
    counts and the lists never disagree silently. The wording of that note
    is Or's, with the rest of the viewer's copy. The probe before a key is
    made has its own bound (20 seconds an attempt, under "No key is ever
    made…"), and answers 503 when it runs out; the next attempt carries on.
  - It does not use `ClientIDDataTypeMtimeIndex`, which projects only
    `Folder` besides its keys (`gosync/table.json`) and has no `Specifics`.
    Deleted rows are skipped, as for the counts. It opens sealed rows with the
    account's data key; a row without the magic is read as it is only while
    the entry is not `sealed`, and otherwise counted as "could not be shown".
    go-sync stays the only writer (ADR 0008).
- **Decoding.** Identity stays standard-library only. A small protobuf wire
  reader (`identity/pbwire.go`) reads just the fields the pages show, with
  field numbers taken from go-sync's `schema/protobuf/sync_pb/*.proto` at
  `GO_SYNC_REF` and cited beside each.
- **Only the four kinds are ever decoded:** bookmarks (32904), history
  (963985), open tabs (50119), reading list (411028). Passwords, payment
  methods, addresses and every other type are never opened by the viewer. A
  test seeds a password row and a payment row and fails if any byte of their
  contents appears in any viewer response.
- **Limits a person will see:** the history page shows the history rows in
  the account's partition, the same rows the counts include; go-sync's table
  sets no expiry on them. A row that does not open, or whose contents the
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
  web sign-in cannot expose them. That does not make a stolen web sign-in
  harmless: history and open tabs, which the viewer shows, often carry
  password-reset links, OAuth codes and session ids in their URLs, and a
  stolen sign-in exposes those along with everything else on the four pages.
  This is why the viewer waits for #25's removable sign-ins, and the viewer
  issue's pull request has it in front of Or with the page copy.
- **Passwords on the web** are a possible later opt-in behind an extra step.
  It is Or's decision, not designed or built now.

## The optional passkey lock (opt-in, ships later)

Designed here to the level of its contracts. It gets its own design pass when
Or schedules it, because two things have to be proven in ngp-browser first
(below).

- **What it is.** For an account that turns it on, the devices encrypt
  everything before upload, with Chromium's own encrypted format (the
  custom-passphrase mode the fork currently hides), using an **account key**
  made on the device. The server stores only ciphertext and never has the
  account key. Only for these accounts, and only on NGP Browser and NGP Phone
  (see "On the web" below), is the data end-to-end encrypted, and only then
  may any text say so.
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
  server-side viewer shows nothing for such an account, and the server-side
  data key is never sent to the page.
- **Web unlock is inside NGP's trust boundary.** The page that runs the
  passkey and decrypts is script that identity serves from id.ngp.one. That
  script receives the passkey's PRF output and the opened account key, so a
  changed deploy of identity (by NGP, or by anyone who controls the VM) could
  read the data of anyone who unlocks on the web. For the web viewer the
  passkey lock is therefore not end-to-end, and no text may say that NGP
  cannot read data opened on the web. Only NGP Browser and NGP Phone, whose
  code is not served by NGP's server at the moment of unlock, can support
  "NGP can't read it". The passkey lock's own design pass (#32) keeps this
  limit unless it moves decryption out of server-supplied script, and decides
  with Or whether web unlock ships at all under it.
- **The server lock stays underneath.** go-sync still seals what it is given.
  For these accounts it adds nothing a person relies on.
- **What stays visible to NGP even then:** how many items of each type, their
  sizes and when they changed, and (above) anything opened through the web
  viewer. Or should have this in front of them when approving the words.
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
can't read it. Those words must not cover data opened in the web viewer, which
runs NGP-served script (see "Web unlock is inside NGP's trust boundary"
above). That pull request changes the test "privacy.html: sync is not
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
   identity:** the vault file, master key and rotation, `/vault/unwrap`,
   `/vault/create` and `/vault/sealed` on `:8302`, the `dev` claim, the destroy
   step in account deletion, the runbook. Waits for #27 and #24.
3. **[#30](https://github.com/orzelig/ngp-sync/issues/30), go-sync seals synced
   data:** `0003-ngp-seal.patch`, the key cache, sealing of old rows and the
   `sealed` mark, the two admin routes, identity's forget call. Waits for #29.
4. **[#31](https://github.com/orzelig/ngp-sync/issues/31), web viewer:** the
   four read-only pages at id.ngp.one and the privacy sentence. Waits for #30
   and #25.
5. **[#32](https://github.com/orzelig/ngp-sync/issues/32), passkey lock, server
   side (design first):** envelopes, passkey registration, the reset, the
   in-page viewer, the privacy wording. Waits for #30, #31 and the two browser
   spikes. It needs its own design pass, so a person moves it to Design when Or
   schedules it.

A person or the board places #29, #30 and #31 in Build; their Dependencies
sections hold them until what they wait for has shipped. Their bodies were
written from the first version of this document, before the review rounds
that added nonce and tag rules, `/vault/sealed` and its operator form, the
complete walk before any mark, the per-account `sealed` set in go-sync's
cache, `seal-idle`'s repeated walks and its "sealed without a key" report, the
viewer's 200-match pages resuming after the last row listed, the counts with
no 60-page cap, the admin-secret check on `/vault/create`, idempotent destroy
and the single check-then-insert, identity's probe that refuses to make a key
for a partition that already holds a sealed row, `seal-idle`'s "partly
sealed" case, the wipe handler's removal from the `sealed` set, and the
5-second bound on the viewer's walks. Where an
issue body and this document differ, this document is the contract.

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
- No integrity for the readable bookkeeping. Someone who can write the sync
  table can still delete rows or change `Deleted`, `ParentID`,
  `UniquePosition` or the times; the seal covers the contents and titles only.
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
- A partition that `seal-idle` reports as sealed without a key, or a
  "partly sealed" ClientID with no entry in `vault.json`, or an identity log
  line "sealed without a key", means `vault.json` is missing entries. The
  runbook says to restore it from its backup. Until then identity answers 503
  for those accounts and makes no key, so their syncs write nothing and the
  restored file still opens their rows.
- Rolling go-sync back to a build without `0003` after rows are sealed would
  serve sealed bytes to devices as broken items, so the runbook forbids it and
  says how to check for sealed rows first.

## Contract impact

None from this document. The build issues add: the `dev` claim in access
tokens (additive; go-sync and the apps ignore it), `/vault/unwrap`,
`/vault/create` and `/vault/sealed` on identity `:8302` (unwrap and create
answer 503 for a partition that holds sealed rows and has no entry), two admin routes on
go-sync `:8296` (replacing ADR 0008's "only that route"), the sealed row
format, and 401 for Brave-style tokens. `POST /account/delete` gains a step and
a 500 case.

## Tests the build issues carry

Each build issue carries its own tests, including control's list: one test per
refusal in the unwrap table, crypto-erase on delete, and that go-sync's
environment holds no master key. Beside them: the shared sealing test vector in
both go-sync and identity, that port 8302 is neither published nor proxied,
and that no viewer response contains any byte of a seeded password or payment
row. And, from the review of this design:

- Sealing the same item twice gives two different nonces, and a row with a
  changed tag, nonce or aad is refused before any of it is parsed.
- `/vault/create` with `VAULT_INTERNAL_SECRET` answers 401 and creates nothing.
- Two concurrent first unwraps for one ClientID end with one stored entry, and
  both callers get its key. An unwrap racing a create ends with one stored
  entry: the unwrap caller gets its key, and a create that loses answers 409
  with an empty body and gets no key.
- A failed vault save returns no key and leaves no entry.
- A `vault.json` with a missing or zero `cutover` does not start the vault, and
  rotation keeps `cutover` unchanged.
- Destroying an entry that is not there succeeds and leaves the file as it was;
  the account-delete retry after a failed record save reaches the record
  delete.
- After `/vault/sealed`, a row without the magic fails the sync request and is
  counted as "could not be shown" in the viewer; before it, the row is read.
- The sync pass over 200 sealed rows followed by one unsealed row (so the
  first page holds no unsealed row and `LastEvaluatedKey` is set) does not
  call `/vault/sealed` until the unsealed row is sealed; if the key lapses
  first, that row stays readable and `sealed` stays unset.
- Two tokens of one account are cached; after one pass's `/vault/sealed`
  returns 204, both cache entries are `sealed`, and a row without the magic
  fails for either token. A failed mark leaves both unset.
- An unwrap that read `sealed: false` before the mark and stores its cache
  entry after the 204 is still treated as `sealed`. A 204 lost on the way back
  leaves the vault marked and go-sync's set unchanged; the next pass sends
  `/vault/sealed` again, gets 204, the vault's mark is unchanged, and the
  account is then `sealed` for every token. Removing a device (`Forget`)
  leaves the account `sealed`.
- The wipe handler removes the ClientID from go-sync's `sealed` set; `Forget`
  and identity's vault destroy do not. After a delete and a new sign-in with
  the same X account (the same ClientID), go-sync treats the account as not
  `sealed` and starts a pass for it.
- `seal-idle` over an idle account with no entry creates its key, seals its
  rows, sets `sealed` with `SYNC_ADMIN_SECRET` after a complete walk, and
  drops the key; a row without the magic written afterwards then fails the
  account's next sync. `seal-idle` over an account with no unsealed rows and
  an unmarked entry marks it without creating or opening a key. A mark that
  fails, or a walk that still finds a row without the magic, leaves `sealed`
  unset.
- `seal-idle` over an idle account with no entry, where the first
  conditional update of one row is rejected, retries that row in the same run
  with the key it still holds, marks the account only after a later walk is
  clean, and holds no key when it returns. When every update keeps failing
  until the 15 minutes end, it drops the key, leaves `sealed` unset, and
  counts the account as unsealed after a failure.
- `seal-idle` over a partition whose rows all carry the magic and which has
  no vault entry reports it as sealed without a key, calls `/vault/create`
  never, and leaves the vault file unchanged.
- A mixed partition, some rows with the magic and some without, and no vault
  entry: `seal-idle` calls `/vault/create` never, seals nothing, marks
  nothing, counts it as partly sealed with its ClientID logged, and leaves the
  rows and the vault file unchanged. `/vault/unwrap` with a valid token and
  `/vault/create` with the admin secret for that ClientID each answer 503,
  write no entry and return no key, and a sync request for it writes no row
  and sets no mark. After `vault.json` is restored with the old entry, the
  next unwrap returns that key and every sealed row opens.
- The same probe over a partition with no row carrying the magic lets the
  first unwrap make the key; a probe whose DynamoDB call fails answers 503 and
  writes no entry.
- `/vault/sealed` with `SYNC_ADMIN_SECRET` and a token body, or with
  `VAULT_INTERNAL_SECRET` and a ClientID body, answers 400 and marks nothing;
  neither form's answer carries a key.
- A viewer page over a partition of 300 bookmark rows followed by 50 history
  rows lists all 50 history rows, matching the count.
- A viewer over 450 bookmark rows, served by a DynamoDB stub whose first
  response holds rows 1 to 250, lists rows 1 to 200 on the first page, 201 to
  400 on the second and 401 to 450 on the third, with no row skipped or
  repeated; the second page's `ExclusiveStartKey` is row 200's `ClientID` and
  `ID`. A "next" key naming another ClientID answers 400.
- The counts over a partition longer than 60 Query pages include every row,
  and equal the number of rows the lists show. The viewer's query projects
  `ClientID`.
- A count or list walk that passes its 5-second deadline (a stub that delays
  each response) stops after the response it is processing; the count is
  shown as incomplete, never as a total, and the list's "next" link resumes
  after the last row looked at, with no row skipped or repeated.
- The production `gosync` service in `docker-compose.yml` does not name
  `NGP_SEAL`.
