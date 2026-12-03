# Account deletion fails

Delete my account (id.ngp.one/account → Delete my account) has identity call
go-sync's admin endpoint, `POST http://gosync:8296/admin/account/delete`
(ADR 0008).

## How you know

- **The person sees "We couldn't delete your account."** That is a 502: the
  wipe failed. Their devices are already signed out. The account record and
  session are still there, so they can retry. Some synced data may already be
  gone, and the deletion marker may already refuse their old tokens.
- **The person sees a plain "storage error" (500)** after the wipe: identity
  could not save the deletion of the record. go-sync has already wiped. The
  record and session are kept as they were, so the same retry finishes it.
  Check identity's disk (`docker compose exec identity df -h /data`).
- **The person sees "Account deletion isn't available right now. Nothing was
  changed."** That is a 503: identity has no `SYNC_ADMIN_URL` or
  `SYNC_ADMIN_SECRET`.
- **Identity logs one of these:**
  - `account deletion failed at the sync wipe: go-sync unreachable`
  - `account deletion failed at the sync wipe: go-sync answered <code>`
  - `account deletion disabled: …` (at start)
  - `account deletion: delete record: …` (the save after the wipe failed)
- **go-sync logs one of these:**
  - `ngp admin endpoint disabled` with a reason (at start)
  - `ngp admin endpoint stopped`, with an error: the port could not be bound,
    or the listener died. Sync on 8295 goes on serving without it.
  - `ngp account delete failed`, with the ClientID

Logs never name the X id.

## What to check first

On the VM, in the checkout:

1. **Is the secret set on both services?** Run
   `docker compose exec identity printenv SYNC_ADMIN_SECRET | wc -c` and the
   same for `gosync`. Both must count at least 33 (32 characters and the
   newline), and the values must be equal.
2. **Is it long enough, and different from `SYNC_JWT_SECRET`?** go-sync
   refuses to start the endpoint when the secret is shorter than 32
   characters or equals the JWT secret. Look for `ngp admin endpoint disabled`
   with the reason `SYNC_ADMIN_SECRET is shorter than 32 characters` or
   `SYNC_ADMIN_SECRET equals SYNC_JWT_SECRET`.
3. **Is go-sync up, with the endpoint listening?** Run
   `docker compose logs gosync | grep "ngp admin endpoint"` and look for
   `listening`, with `addr :8296`, and no `stopped` after it. `listening` is
   logged only once the port is bound.
4. **What does the endpoint answer?** From identity's container:
   `docker compose exec identity wget -qO- --post-data '' http://gosync:8296/admin/account/delete`.
   With no secret, wget should report `401 Unauthorized`. A connection error
   ("Connection refused" or "bad address") means the listener
   is not running, or `SYNC_ADMIN_URL` is wrong. It must be
   `http://gosync:8296`.
5. **If go-sync answered 500,** check its log for `ngp account delete failed`.
   - A DynamoDB or Redis error: check `docker compose ps dynamo redis`.
   - `partition still has N items after 5 passes`: something kept writing
     while the wipe ran.

## What to do

- **Missing, short or equal secrets:** set `SYNC_ADMIN_SECRET` in `.env` with
  `openssl rand -hex 32` (64 characters), keep it different from
  `SYNC_JWT_SECRET`, and run `docker compose up -d gosync identity`.
- **go-sync down or DynamoDB/Redis down:** bring them back
  (`docker compose up -d`). Then ask the person to retry from
  id.ngp.one/account/delete. A retry is safe: the wipe is idempotent, and the
  marker is rewritten with the new time.
- **Rolling back:** roll go-sync and identity back together. A go-sync without
  `0002` under the new identity makes every deletion sign the person's devices
  out and then answer 502, and it lets old tokens of already deleted accounts
  sync again, because the old code ignores the markers (ADR 0008, Rollback).
  Redeploy go-sync with `0002` as soon as you can; the markers are still in the
  table and take effect again.

## If that does not work

Delete the account by hand, in the same order as the page.

1. **Wipe go-sync from inside the compose network.**

   ```sh
   docker compose exec identity sh -c 'wget -qO- --header "Authorization: Bearer $SYNC_ADMIN_SECRET" \
     --header "Content-Type: application/json" \
     --post-data "{\"account_id\":\"x:<xid>\"}" http://gosync:8296/admin/account/delete'
   ```

   A 200 answer is `{"account_id":…,"deleted_items":N,"deleted_at":…}`.
2. **Only after a 200, remove the user, its refresh tokens and its
   `web_sign_ins` entries (match on `x_id`)** from identity's store
   (`/data/identity.json` in the `identity_data` volume), as for a "contact us"
   deletion today. Then restart identity. A web sign-in left behind no longer
   signs anyone in, but the privacy page says deleting the account removes it
   (ADR 0014).

Never delete the account's rows in DynamoDB directly, and never use
`ClearServerData` or `DisableSyncChain`. They leave the account disabled for
good, and the same person could never sync again (ADR 0008).
