# 0008. Account deletion goes through a go-sync admin endpoint

- **Status:** accepted
- **Date:** 2026-12-03

## Context

ngp-sync#24 adds Delete my account to id.ngp.one/account. One confirmed action
has to delete the account record, every linked device and all of the account's
synced data on sync.ngp.one.

- **The synced data is in go-sync's DynamoDB table.** Identity only reads it,
  for the item counts on the account page (`identity/dynamo.go`).
- **go-sync derives the sync ClientID from the X id alone**
  (`sha256("ngp-client-id|x:<xid>")`). The same person signing in again lands
  on the same ClientID.
- **A browser's access token can live up to 90 days** (`clampTTLDays`).
  go-sync checks only a token's signature and expiry. Deleting refresh tokens
  in identity does not stop an access token that is already out, and a browser
  still holding one would upload its local data again after the delete.
- **Caddy proxies every path on sync.ngp.one to `gosync:8295`**, so any route on
  that port is public.

zelig set the requirements under Or's mandate (ngp-sync#24, 2026-12-03):

- the wipe goes through a go-sync admin endpoint that is not public and has its
  own secret;
- identity revokes the devices first, then wipes;
- old tokens are refused by their issue time;
- signing in again must work and start from empty;
- the deletion marker is kept 90 days, then removed.

zelig also wrote the privacy page's sentence about the marker.

## Decision

- **go-sync stays the only writer of its table.** Identity asks for the wipe;
  go-sync deletes. `identity/dynamo.go` stays read-only. The go-sync change is
  a new patch, `gosync/0002-ngp-account-delete.patch`, applied after `0001`.
  Its code is in new files, and it does not extend `datastore.Datastore`.
- **The admin endpoint is on its own listener.**
  - It answers `POST /admin/account/delete` on `SYNC_ADMIN_ADDR`, default
    `:8296`, with only that route. Compose does not publish the port and Caddy
    does not name it, so only the compose network reaches it. An identity test
    fails if `docker-compose.yml` publishes 8296 or the Caddyfile names it.
  - It needs `Authorization: Bearer <SYNC_ADMIN_SECRET>`, compared in constant
    time. The listener starts only when that secret is set, is at least 32
    characters, and differs from `SYNC_JWT_SECRET`. It logs `ngp admin
    endpoint listening` only once the port is bound; a bind failure logs `ngp
    admin endpoint stopped`, and sync goes on serving.
  - The body is `{"account_id":"x:<xid>"}`, matching
    `^x:[A-Za-z0-9_-]{1,64}$`, and at most 1 KB. go-sync derives the ClientID
    itself, with the function the JWT path uses.
  - It answers 405 for anything but POST, 401 without the secret, and 400 for
    a bad body, and reads or deletes nothing in those cases. It answers 500
    when the wipe fails part-way, and 200 when the wipe is done. A retry is
    safe.
  - Logs name the ClientID only, never the X id.
- **A wipe, in order:**
  1. Write the deletion marker.
  2. Delete every item in the account's partition, unconditionally: sync
     entities, `Client#` and `Server#` tag items, the item count, and a
     `disabled_chain` marker. Repeat until a query finds nothing, and answer
     500 after 5 passes that still find items.
  3. Write the marker again, with the time the partition was found empty, so
     a token issued while the items were being deleted is refused too. The
     answer's `deleted_at` is this second time.
  4. Delete the Redis keys: the type-mtime key of each data type seen, and both
     interim counts.
  5. Sweep old markers. A sweep failure is logged and does not fail the call.
- **The deletion marker is one item outside the account's partition.**
  - It is `ClientID = "ngp_deleted_accounts"`, `ID = <the account's ClientID>`,
    `DeletedAt = <unix seconds>`, and nothing else. A test fails on a fourth
    attribute or on the account id appearing in the item.
  - A middleware in `SyncRouter`, after `Auth` and before `DisabledChain`,
    answers 401 to a JWT whose `iat <= DeletedAt`. A token with no `iat`
    counts as 0. The `iat` is read only from a token whose signature verified.
    The check fails closed (500) when the marker cannot be read.
  - Brave-style tokens pass unchanged.
  - A token from a later X sign-in has a later `iat`. It passes and finds an
    empty partition, and go-sync recreates the permanent folders because their
    `Server#` tags are gone.
- **The marker lives 90 days.**
  - `datastore.DeletionMarkerRetention` is one constant of 90 days, the longest
    an access token lives. The sweep and the token check both use it.
  - The token check ignores a marker past 90 days even before the sweep removes
    it.
  - The sweep runs when the admin listener starts, after every delete, and
    every hour.
- **Identity's order is: revoke devices, wipe, then delete the record.**
  `POST /account/delete` checks the session, the exact origin and CSRF. It then
  revokes every refresh token, drops link codes and cancels pending phone
  requests, and calls go-sync. Only on a 200 does it delete the user record and
  any refresh token in one save, and clear the session. If the wipe fails, the
  account and session stay, with the devices already signed out, and the
  person can retry. With `SYNC_ADMIN_URL` or `SYNC_ADMIN_SECRET` unset, it
  answers 503 and changes nothing. No store or HTTP call is made while holding
  `a.mu`.
- **No credential is issued while a deletion is in progress.** The handler
  marks the X id as being deleted in the store (`BeginDelete`) before it
  revokes devices, and clears the mark when the request ends. Meanwhile
  `IssueRefreshToken` and the access-token mint refuse the account, and they
  also refuse an X id with no user record. The mint reads its `iat` under the
  store lock, so no access token minted for the account can carry an `iat`
  after go-sync's marker: a browser link code taken just before the delete
  gets a 401, not a token.
- **A failed save keeps the account.** When `DeleteAccount`'s save fails, the
  user and refresh tokens are put back in memory, as the file still has them.
  The handler answers 500 with the session kept, and the same POST can finish;
  go-sync answers 200 to the second wipe.
- **A session or access token is good only for the account that exists now.**
  Sessions are stateless and last 30 days; browser access tokens last up to 90.
  `currentAccount` (`identity/session.go`) accepts one only when its X id has a
  user record and it was issued no earlier than that record's `CreatedAt`,
  compared in whole seconds. A session's issue time is its expiry minus
  `sessionTTL`; a token's is its `iat`. `sessionXID` applies it, so every page
  and POST that reads a session does, and `postAuth` clears the refused cookie;
  `bearerClaims` (`/me`, `/verify`) applies it too. So after a delete, the
  person's next X sign-in, which makes a new record, does not bring back
  another browser's old cookie or a device's old token. `POST /token` already
  fails, because the refresh tokens are gone. A credential issued in the same
  second as the new record is still accepted.
- **The privacy page publishes the marker.** `site/privacy.html`, under
  Retention and deletion, says in zelig's words that the account record,
  devices, sign-ins and synced data are deleted at once, and that a marker
  holding only a one-way hash of the account ID and the time of deletion is
  kept up to 90 days, then removed. Three things are tied to that wording: what
  the marker holds, its 90 days, and "at once", which means the one confirmed
  request. A change to any of them changes the page in the same pull request,
  with Or's approval of the new wording.
- **The privacy page publishes the backups' limit.** Right after the marker
  sentence it says, in zelig's words under Or's overnight delegation: "If we
  keep backups of our servers, deleted data can stay in them until they
  expire, at most 14 days later." That is the optional nightly disk snapshots
  `provision/gcloud.sh` documents, kept 14 days. A longer snapshot retention,
  or another backup, changes the page in the same pull request.

## What this rules out

- **Identity deleting the DynamoDB rows itself.** It was ruled out at intake.
  Two writers to go-sync's table would have to agree on its item kinds and its
  cache.
- **`ClearServerData` or `DisableSyncChain`.** They leave a `disabled_chain`
  marker in the account's partition, which answers `DISABLED_BY_ADMIN` for
  good. Because the ClientID is fixed per X id, the same person could never
  sync again.
- **A marker inside the account's partition**, like `disabled_chain`. Sweeping
  it would need a full table scan, and the partition would never be empty.
- **No marker.** A still-linked browser would keep syncing for up to 90 days
  and upload its data again.
- **Keeping the marker indefinitely.** It is a trace of the deleted account
  that no token needs after 90 days, and the privacy page promises its removal.
- **A route on go-sync's sync port (8295).** Caddy proxies every path there, so
  the route would be public.
- **Deferring any part of the deletion** to a background job or a later sweep.
  The page says "at once".

## What would make this worth revisiting

- **Access tokens outliving 90 days.** If `clampTTLDays` ever allows more, the
  retention, the constant and the privacy page change together.
- **A second caller.** NGP Phone's "Delete everything NGP keeps" (request G3)
  cannot use the session route. It needs its own contract, not a reuse of the
  admin secret.
- **The remaining windows.**
  - A commit that is already past the token check when the marker is written
    can land during the wipe. The repeat-until-empty passes catch it unless it
    lands after the last pass.
  - A marker can outlive its 90 days by up to an hour, until the next sweep.
    The token check already ignores it by then.
  - If either window starts to matter, the wipe needs a lock that go-sync's
    commit path honours.
- **Rollback.** Deploying a go-sync without `0002` leaves the markers in the
  table, where the old code ignores them. Old tokens of deleted accounts would
  work again until the new build is back.
- **Backups.** The wipe covers the live table, Redis and identity's store. A VM
  disk snapshot still holds deleted data until it ages out; the privacy page
  says so, for at most 14 days. Keeping snapshots longer changes that sentence.
