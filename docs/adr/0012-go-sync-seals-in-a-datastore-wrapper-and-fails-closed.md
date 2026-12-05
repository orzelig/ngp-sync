# 0012. go-sync seals in a datastore wrapper and fails closed

- **Status:** accepted
- **Date:** 2026-12-05

## Context

ADR 0010 and `docs/design/sync-data-lock.md` decided what the sync data lock
is: go-sync seals each synced row's `Specifics`, `Name` and `NonUniqueName`
with the account's data key from identity's vault, holds that key in memory
only, seals rows from before the lock in place, and marks an account `sealed`
once a complete walk finds no row without the magic. Issue #30 builds it as
`gosync/0003-ngp-seal.patch`, on brave/go-sync at the pinned ref, after
`0001` and `0002`.

go-sync's code at that ref decides how the patch has to work. Upstream calls
the commit handler with `context.TODO()`, so nothing a middleware puts in the
request's context reaches the datastore on a commit. Upstream's update only
sets attributes: it never removes one, and it keeps the stored `Name` when the
device sends none. Upstream turns a datastore error in GetUpdates into a 200
with a sync error code. The admin listener from `0002` cuts answers off at 30
seconds. Identity's search for sealed rows before it makes a key can take 20.

The server holds the keys and can read synced data. The lock is about a copy of
the table or of Redis on its own.

## Decision

- **A wrapper around the datastore, installed inside `SyncRouter`.**
  `ngpseal.Wrap` seals in `InsertSyncEntity`, `InsertSyncEntitiesWithServerTags`
  and `UpdateSyncEntity`, and opens in `GetUpdatesForType`. Every other method
  passes through, and `datastore.Datastore` is not extended. The one line that
  installs it is in `controller/controller.go`, not `server.go` as the design
  document had it, so the server and every test that builds `SyncRouter` go
  through it. `SyncRouter` with no sealer panics unless `NGP_SEAL=off`.
- **The key travels in the request's context.** `NGPVault` puts a request
  record (ClientID, key, token, the account's counter, the table) in the
  context, and `command.go` passes `context.WithoutCancel(ctx)` to the commit
  handler instead of `context.TODO()`. Commits still cannot be cancelled by
  the client. The wrapper finds the key there and nowhere else; with none, it
  writes nothing.
- **An update reads the row first.** A sealed row holds its names inside the
  envelope, so the wrapper reads the current row and carries a name over when
  the device sends none, as upstream would. A row from before the lock is
  sealed in place first, so its readable name never outlives the update.
- **The in-place step** is one conditional update: `SET Specifics`,
  `REMOVE Name, NonUniqueName`, on condition that `Version`, `Mtime` and
  `Specifics` are what was read. ADR 0010 named `Version` and `Mtime`; this
  adds `Specifics`. `Version`, `Mtime` and `DataTypeMtime` are not touched,
  and a missing row is never written back.
- **A response guard makes an untrusted row a 500.** A row that does not open,
  or a row without the magic in a sealed account, flags the request. The guard
  answers 500 with no body, whatever upstream would have written, and the
  wrapper writes nothing more in that request.
- **A build with `0003` never serves a sealed row raw, even with
  `NGP_SEAL=off`.** With sealing off, rows are written as upstream writes them
  and a sealed row read back still fails closed.
- **Identity's 401 `internal` gives the device 503.** It means
  `VAULT_INTERNAL_SECRET` differs between the two containers; telling every
  browser its sign-in is bad would be wrong. Every other 401 and every 403 is a
  401 to the device, as ADR 0010 says. This is the one place go-sync reads the
  error word on unwrap.
- **A forget or a wipe beats an answer in flight.** Each account has a
  counter. `Forget` drops the account's cached keys, bumps the counter and
  cancels its pass. An unwrap or a `/vault/sealed` answer that began before the
  bump caches nothing and adds nothing to the sealed set. `Wiped` is `Forget`
  plus removal from the sealed set, and only the wipe calls it.
- **A walk that sealed nothing waits before the next:** 1 second, doubling to
  30, back to 1 once a row is sealed. ADR 0010 says walk again until clean or
  the key lapses; this keeps a row that cannot be sealed from spinning for 15
  minutes.
- **`seal-idle` adds `done` to ADR 0010's nine counts.** It starts no new
  account 10 minutes after the call began and never stops inside one: the 15
  minutes per account are ADR 0010's. It lifts the admin listener's write
  deadline for its own request only.
- **go-sync waits 25 seconds for `/vault/unwrap` and `/vault/create`,** and 10
  for `/vault/sealed`, because identity's probe can take 20.

## What this rules out

- **Finding the key by the entity's ClientID in the cache, with no change to
  `command.go`.** A commit could then be sealed with a key from another
  device's request after this device was forgotten, and "no key for this
  request" would mean nothing.
- **Wrapping in `server.go`.** Every test that builds `SyncRouter` would
  bypass the wrapper, and so could a later caller.
- **A copy of upstream's update with `REMOVE` added.** About a hundred lines
  that would drift from upstream each time `GO_SYNC_REF` moves.
- **Dropping the name when an update sends none.** A device would then read
  back something an unsealed go-sync would not have sent.
- **A sync error code in a 200 for an unreadable row.** It is what upstream
  does with any datastore error, but ADR 0010 says 500, and a 200 invites the
  device to carry on.
- **Telling 401 `internal` from 401 `token` with a second call to identity.**
  A second request, and a race between the two.
- **Keeping `sealed` with each token's cache entry.** Another device's cached
  `false`, or an unwrap that lands after the mark, would keep serving rows
  without the magic.

## Limits accepted

- **History rows are updated with no version check upstream.** Two devices
  updating the same history row in the same instant, one without a name, can
  lose that name.
- **Freed pages.** Sealing rewrites rows through DynamoDB. The database file
  under `dynamo_data` can keep old bytes in freed pages until they are reused,
  and a table backup taken before sealing holds readable rows; the runbook
  says to delete that backup once sealing is confirmed.
- **No way back.** Once a row is sealed, go-sync cannot go back to a build
  without `0003`.

## What would make this worth revisiting

- An upstream change to the commit path (a real context, or an update that
  removes attributes) would let the `command.go` line, or the read before an
  update, go.
- A web viewer or another reader of the table that needs a different place to
  open rows.
- Anything of Or's still syncing with a Brave seed: those tokens get 401 while
  sealing is on.
