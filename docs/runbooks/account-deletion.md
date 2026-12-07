# Account deletion fails

Delete my account (id.ngp.one/account → Delete my account) has identity call
go-sync's admin endpoint, `POST http://gosync-backend:8296/admin/account/delete`
(ADR 0008). The endpoint answers on the `backend` compose network only, which
Caddy is not on (ADR 0018, `docs/runbooks/key-vault.md`, "The networks").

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
   `listening`, with `addr gosync-backend:8296`, and no `stopped` after it. `listening` is
   logged only once the port is bound.
4. **What does the endpoint answer?** From identity's container:
   `docker compose exec identity wget -qO- --post-data '' http://gosync-backend:8296/admin/account/delete`.
   With no secret, wget should report `401 Unauthorized`. A connection error
   ("Connection refused" or "bad address") means the listener
   is not running, or `SYNC_ADMIN_URL` is wrong. It must be
   `http://gosync-backend:8296`: `gosync:8296` can resolve on the `edge`
   network, where the port is refused.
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
- **Rolling back:** don't roll back go-sync. Once any row is sealed, a build
  without `0003` sends sealed bytes to devices as broken items, and it writes
  readable rows into accounts marked sealed
  ([“No rollback”](key-vault.md#no-rollback)). The patches apply in order, so
  a build without `0002` is also a build without `0003`. Such a build would
  also ignore the deletion markers and let old tokens of deleted accounts sync
  again (ADR 0008, Rollback). Fix a broken deletion forward. Don't roll
  identity back to a build without the vault either: sync stops for every
  account ([“Rolling identity back”](key-vault.md#rolling-identity-back)).

## If that does not work

Delete the account by hand, in the same order as the page: cut the devices
off, wipe, destroy the vault entry, remove the record. Identity is stopped
before the wipe and stays stopped until the record is gone, for three reasons:

- A stopped identity issues no token and answers no unwrap. Otherwise a device
  could refresh and sync after the wipe and write new sealed rows. Once the
  entry is destroyed, no key opens those rows, and the same person signing up
  again gets 503 for good.
- Identity keeps `vault.json` and `identity.json` in memory and rewrites each
  whole file on its next save. A stopped identity can't overwrite your edit.
- You have to stop it anyway to edit either file safely.

While identity is stopped, nobody can sign in. Other accounts' sync also starts
answering 503 as go-sync's cached keys lapse (15 minutes at most). Do the steps
without a pause.

1. **Work out the account's ClientID** on the VM (`syncClientID`,
   `identity/dynamo.go`):

   ```sh
   printf '%s' 'ngp-client-id|x:<xid>' | sha256sum
   ```

   The hex before the `-` is `<ClientID>` below.
2. **Stop identity:** `docker compose stop identity`.
3. **Wipe go-sync from its own container.** Identity is stopped, so the
   request runs in `gosync`, which reads the secret from its own environment:

   ```sh
   docker compose exec gosync sh -c 'wget -qO- --header "Authorization: Bearer $SYNC_ADMIN_SECRET" \
     --header "Content-Type: application/json" \
     --post-data "{\"account_id\":\"x:<xid>\"}" http://gosync-backend:8296/admin/account/delete'
   ```

   It uses the backend name, still from go-sync's own container: `localhost`
   does not answer on 8296.

   A 200 answer is `{"account_id":…,"deleted_items":N,"deleted_at":…}`. On any
   other answer, start identity again (`docker compose start identity`),
   change nothing else, and go back to "What to check first".
4. **Only after a 200, destroy the account's vault entry.** Copy `vault.json`
   out, remove the entry and copy it back, as in `key-vault.md`, "Recovering an
   account", (a):

   ```sh
   docker compose cp identity:/data/vault.json vault-before-delete.json
   docker run --rm -i ghcr.io/jqlang/jq:1.7.1 'del(.keys["<ClientID>"])' \
     < vault-before-delete.json > vault-after-delete.json
   chmod 600 vault-after-delete.json
   docker compose cp vault-after-delete.json identity:/data/vault.json
   rm vault-before-delete.json vault-after-delete.json
   ```

   - The file must stay mode 0600 and owned by identity's user.
   - If the account has no entry, the file comes out unchanged. That is fine.
   - Remove both copies at once, because the first still holds the wrapped key.
   - A `vault.json` backup taken earlier still holds the entry. After a restore,
     remove it as `key-vault.md`, "Restoring an older vault.json", says.
5. **With identity still stopped, remove the user, its refresh tokens and its
   `web_sign_ins` entries (match on `x_id`)** from identity's store
   (`/data/identity.json` in the `identity_data` volume), as for a "contact us"
   deletion today. A web sign-in left behind no longer signs anyone in, but the
   privacy page says deleting the account removes it (ADR 0014).
6. **Start identity:** `docker compose start identity`. Check its log against
   `key-vault.md`, "What a healthy start logs". Then check the entry is gone:
   `docker compose exec identity grep -c '<ClientID>' /data/vault.json`
   prints 0.

Never delete the account's rows in DynamoDB directly, and never use
`ClearServerData` or `DisableSyncChain`. They leave the account disabled for
good, and the same person could never sync again (ADR 0008).
