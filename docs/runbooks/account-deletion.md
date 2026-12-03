# Account deletion fails

Delete my account (id.ngp.one/account → Delete my account) has identity call
go-sync's admin endpoint, `POST http://gosync:8296/admin/account/delete`
(ADR 0008).

## How you know

- **The person sees "We couldn't delete your account."** That is a 502: the
  wipe failed. Their devices are already signed out. The account record and
  session are still there, so they can retry.
- **The person sees "Account deletion isn't available right now. Nothing was
  changed."** That is a 503: identity has no `SYNC_ADMIN_URL` or
  `SYNC_ADMIN_SECRET`.
- **Identity logs one of these:**
  - `account deletion failed at the sync wipe: go-sync unreachable`
  - `account deletion failed at the sync wipe: go-sync answered <code>`
  - `account deletion disabled: …` (at start)
- **go-sync logs one of these:**
  - `ngp admin endpoint disabled` with a reason (at start)
  - `ngp account delete failed`, with the ClientID

Logs never name the X id.

## What to check first

On the VM, in the checkout:

1. **Is the secret set on both services?** Run
   `docker compose exec identity printenv SYNC_ADMIN_SECRET | wc -c` and the
   same for `gosync`. Both must count more than 1 character, and the values
   must be equal.
2. **Does it differ from `SYNC_JWT_SECRET`?** If the two are equal, go-sync
   refuses to start the endpoint. Look for `ngp admin endpoint disabled` with
   the reason `SYNC_ADMIN_SECRET equals SYNC_JWT_SECRET`.
3. **Is go-sync up, with the endpoint listening?** Run
   `docker compose logs gosync | grep "ngp admin endpoint"` and look for
   `listening`, with `addr :8296`.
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

- **Missing or equal secrets:** set `SYNC_ADMIN_SECRET` in `.env` with
  `openssl rand -hex 32`, keep it different from `SYNC_JWT_SECRET`, and run
  `docker compose up -d gosync identity`.
- **go-sync down or DynamoDB/Redis down:** bring them back
  (`docker compose up -d`). Then ask the person to retry from
  id.ngp.one/account/delete. A retry is safe: the wipe is idempotent, and the
  marker is rewritten with the new time.

## If that does not work

Delete the account by hand, in the same order as the page.

1. **Wipe go-sync from inside the compose network.**

   ```sh
   docker compose exec identity sh -c 'wget -qO- --header "Authorization: Bearer $SYNC_ADMIN_SECRET" \
     --header "Content-Type: application/json" \
     --post-data "{\"account_id\":\"x:<xid>\"}" http://gosync:8296/admin/account/delete'
   ```

   A 200 answer is `{"account_id":…,"deleted_items":N,"deleted_at":…}`.
2. **Only after a 200, remove the user and its refresh tokens** from identity's
   store (`/data/identity.json` in the `identity_data` volume), as for a
   "contact us" deletion today. Then restart identity.

Never delete the account's rows in DynamoDB directly, and never use
`ClearServerData` or `DisableSyncChain`. They leave the account disabled for
good, and the same person could never sync again (ADR 0008).
