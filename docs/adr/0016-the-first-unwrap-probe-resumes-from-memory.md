# 0016. The first-unwrap probe resumes from memory

- **Status:** accepted
- **Date:** 2026-12-05

## Context

Before identity makes an account's first data key, it searches the account's
partition in the sync table for a row that is already sealed (ADR 0010, ADR
0015, `docs/design/sync-data-lock.md`, "No key is ever made for a partition
that already holds a sealed row"). The search pages through the partition with
`LastEvaluatedKey`, and one attempt has 20 seconds (`vaultProbeTimeout`):
go-sync waits 25 seconds for the unwrap (`UnwrapTimeout` in
`gosync/0003-ngp-seal.patch`), and the vault server writes within 30
(`WriteTimeout`). Until this decision every attempt started from the beginning
of the partition, so a partition too big for one attempt answered 503 on every
retry, for good, and the runbook's deploy step said not to deploy over one
(ngp-sync#41).

Keeping progress between attempts is only safe while nothing the earlier
attempt already searched can have become sealed since. A sealed row is only
ever written by someone holding the account's data key, and a key only ever
comes from a vault entry.

## Decision

- **The vault keeps a probe cursor per ClientID, in memory only.** An attempt
  that runs out of time, or whose DynamoDB call fails, keeps the last
  `LastEvaluatedKey` whose page it read in full and found no sealed row on
  (`Vault.resume`). The next `/vault/unwrap` or `/vault/create` for that
  ClientID starts its Query there. Nothing is added to `vault.json`, no route
  changes, and go-sync is not touched.
- **The cursor lives only while the account has had no entry.** It is dropped
  when an entry is made for the ClientID (`createLocked`, after its save),
  when the ClientID's entry is destroyed (`Destroy`), when the probe ends (a
  sealed row found, or the end of the partition reached), and by any restart,
  since it is only in memory. An attempt that began before the cursor was
  dropped or replaced writes nothing back, and of two attempts from the same
  cursor, the first to finish moves it and the second does not move it back.
  The cursor has no time limit of its own: its age is not what makes it
  unsafe.
- **No cursor in the first 16 minutes after the vault opens**
  (`vaultProbeSettle`, `unwrapMaxCache` plus a minute). After a restart onto
  an older `vault.json`, go-sync can still hold a key the vault no longer
  has: in its cache for at most 900 seconds, or in a `seal-idle` run for at
  most 15 minutes after its 201. Such a key can seal a row behind a cursor.
  Attempts in that window start from the beginning and keep nothing, as
  before this decision; after it, every key from before the restart has
  lapsed and the argument above holds.
- **One attempt is a hard 20 seconds.** `probeSealedRows` waits for each
  Query or for the attempt's end, whichever is first, so a DynamoDB call in
  flight at the deadline (up to 8 seconds more, `identity/dynamo.go`) no
  longer makes the attempt run past it; the abandoned call ends by itself and
  its answer is thrown away. 20 seconds leaves 5 inside go-sync's 25-second
  wait for the sign-in checks and the save, and 10 inside the vault server's
  30-second `WriteTimeout` for the 503. A test reads go-sync's number from the
  patch and fails if the three fall out of that order.
- **A time-out is logged as progress**: `vault: <route> probe out of time
  client=<ClientID>: the next request carries on`, apart from `probe failed`.
  Both answer 503 `unavailable`. The cursor is never logged: it holds a row ID.
- ADR 0010's and 0015's "runs past 30 seconds" for the probe is now 20 seconds
  an attempt, carried on by the next.

## What this rules out

- **The cursor in `vault.json`.** A restored file would bring back a cursor
  from before the rows it skips were sealed, which is the one case the probe
  exists for. It would also add an fsync'd save to every attempt out of time.
- **Dropping the cursor after a short time.** A browser's retry delay after a
  503 grows with each try and can reach hours, so any limit short enough to
  matter would throw away the progress this is for, and age is not what makes
  a cursor unsafe.
- **Searching the skipped part again at the end.** Sealing in place does not
  touch `Mtime` or `DataTypeMtime`, so there is no cheaper query than the full
  search, and it would time out the same way.
- **Carrying on in the background after the 503.** It would get the key
  sooner, but adds goroutines that outlive their request and a limit on how
  many run, on a 1 GB VM.

## What would make this worth revisiting

- A way to seal a row without an entry in identity's vault (a key held
  elsewhere, or a vault that is not the only source of keys): the cursor's
  safety rests on sealing needing an entry.
- go-sync keeping a key longer than `unwrapMaxCache`, or a `seal-idle` run
  longer than 15 minutes: `vaultProbeSettle` has to outlast both.
- Retries proving too slow for the biggest partitions in practice: then the
  background search above is worth its own issue.
- go-sync's `UnwrapTimeout` changing: the 20 seconds an attempt follows it.
