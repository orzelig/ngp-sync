# The key vault

Identity keeps one data key per account in `vault.json`, beside `DATA_FILE`
on the `identity_data` volume (`/data/vault.json` in the container). Each key
is wrapped by `VAULT_MASTER_KEY`, which only identity's environment holds.
go-sync will ask for a key on `POST http://identity:8302/vault/unwrap`, with
`VAULT_INTERNAL_SECRET` and the device's own sign-in (#30). Design:
[`docs/design/sync-data-lock.md`](../design/sync-data-lock.md),
[ADR 0010](../adr/0010-synced-data-is-locked-with-keys-in-a-separate-vault.md),
[ADR 0015](../adr/0015-the-key-vault-fails-closed-and-identity-stays-up.md).

The server holds the keys and can read synced data. The vault guards against
one thing: a copy of the sync table, of Redis or of `vault.json` leaking on
its own. A copy of the whole VM disk holds the master key (in `.env`) and the
data together, and is not protected.

## Before the first deploy

1. **Create both values**, in the VM's `.env` only (never in the repository,
   never on the `gosync` service):

   ```sh
   echo "VAULT_MASTER_KEY=1:$(openssl rand -hex 32)" >> .env
   echo "VAULT_INTERNAL_SECRET=$(openssl rand -hex 32)" >> .env
   ```

   Each must differ from `SYNC_JWT_SECRET`, `SYNC_ADMIN_SECRET` and the other;
   `VAULT_INTERNAL_SECRET` must be at least 32 characters. Compose refuses to
   start `identity` without them.
2. **Back up the master key** somewhere that is not the VM and not where
   `vault.json` is backed up (a password manager, say). Do it again after each
   rotation.
3. **Back up `vault.json` on a schedule, not once:** every new account adds an
   entry. Keep its backups apart from the master key's. Copy it out of the
   container and off the VM, for example daily:

   ```sh
   docker compose cp identity:/data/vault.json "vault-$(date -u +%F).json"
   ```

   Then move that file to the backup store, which is neither the VM nor
   where the master key is kept, and delete it from the VM.
   **Keep no `vault.json` backup longer than 14 days.** Each copy still holds
   the wrapped keys of accounts deleted after it was taken. The privacy page
   promises that backups keep deleted data at most 14 days, so delete every
   copy once it is 14 days old.
   The optional nightly disk snapshot (`provision/gcloud.sh`, 14 days) is
   **not** this backup: it holds `.env`, and so the master key, together with
   `/data/vault.json`.
4. Redeploy identity: `docker compose up -d --build identity`.

**Losing the master key, or `vault.json`, loses every account's synced data
on the server.** Devices keep their local copies and upload them again after a
reset.

## What a healthy start logs

`docker compose logs identity | grep vault`:

- `vault: created vault.json, cutover <time>`: the first start. `cutover` is
  written once and never changes. Tokens with no `dev` claim (from before this
  deploy) are unwrapped until `cutover` + 90 days, and only when issued before
  `cutover`.
- `vault ready: master key version <n>, <count> entries`
- `vault listening on :8302 (compose network only)`

## "vault is off"

A bad configuration turns the vault off and leaves identity running: sign-in,
the account page and Delete my account keep working, and the vault's routes
answer 503 `unavailable`. Identity logs one line saying why; it never names a
key or a secret.

| Log line | What to do |
|---|---|
| `VAULT_MASTER_KEY is not set, so the vault is not configured` | Add it to `.env` (above). Compose requires it, so this means identity ran outside compose. |
| `VAULT_MASTER_KEY is malformed: …` | It must be `<version>:<64 hex>`, version 1 or more. |
| `VAULT_MASTER_KEY equals <name>` / `VAULT_INTERNAL_SECRET equals …` | Every secret must be its own. Make a new one of the two named. Never change `SYNC_JWT_SECRET` for this: rotating it wipes every user's sync data. |
| `VAULT_INTERNAL_SECRET is not set or shorter than 32 characters` | `openssl rand -hex 32`. |
| `the sync table is not configured (AWS_ENDPOINT, TABLE_NAME)…` | The vault checks the sync table before it makes a key; identity needs both variables (compose sets them). |
| `the check value does not open with the master key of version <n>: wrong key` | `VAULT_MASTER_KEY` is not the key this `vault.json` was made with. Put back the key from your backup. **Do not delete `vault.json`** to "fix" it. Nothing was written. |
| `vault.json has a missing, zero or future cutover` / `vault.json does not parse` | The file was edited or damaged. Restore it from its backup. |
| `an entry is on version <n>, which matches neither master key` | Set `VAULT_MASTER_KEY_OLD` to the key of that version, and rotate (below). |
| `the check value is on version <n>, which matches neither master key` | The same as the line above, for the file's check value: set `VAULT_MASTER_KEY_OLD` to the key of version `<n>`, and rotate. |
| `VAULT_MASTER_KEY_OLD is malformed: …` | It must be `<version>:<64 hex>`, like `VAULT_MASTER_KEY`. |
| `VAULT_MASTER_KEY_OLD must be a different key on a lower version than VAULT_MASTER_KEY` | The two are swapped, or share a version or a key. The newer key goes in `VAULT_MASTER_KEY`, with the higher version. |
| `VAULT_MASTER_KEY_OLD equals <name>` | The old key must not be any other secret either. Put back the old master key from its backup. |
| `an entry on version <n> does not open with VAULT_MASTER_KEY_OLD` | `VAULT_MASTER_KEY_OLD` is not the key that version was made with. Put back the right one from its backup. Nothing was written. |
| `vault.json is unreadable: …` | The file is there but identity can't open it: check its owner and mode (0600, identity's user) and the volume. Nothing was changed. |
| `cannot create vault.json` / `cannot save the rotated vault.json` | Check the volume: `docker compose exec identity df -h /data`. Nothing was changed. |

## Rotating the master key

1. Back up `vault.json`.
2. In `.env`, move the current value to `VAULT_MASTER_KEY_OLD` and set a new
   `VAULT_MASTER_KEY` with the next version number:
   `VAULT_MASTER_KEY=2:$(openssl rand -hex 32)`.
3. Back up the new key, then redeploy identity.
4. Identity wraps every entry again with the new key, in one save, and logs
   `vault: nothing is on version 1 any more; VAULT_MASTER_KEY_OLD can be removed`.
   The data keys themselves do not change; nothing in the sync table is read
   or touched.
5. **Back up `vault.json` again at once**, as in "Before the first deploy",
   step 3. Every earlier backup, step 1's included, is still wrapped with the
   old key; this is the first one wrapped with the new key.
6. Remove `VAULT_MASTER_KEY_OLD` from `.env` and redeploy.
7. **Keep the old master key's backup until every `vault.json` backup wrapped
   with it has aged out** (14 days after step 5's backup), then delete it.
   Until then, restoring one of those backups needs the old key, set as
   `VAULT_MASTER_KEY_OLD` with the current key as `VAULT_MASTER_KEY`.

If the old key is wrong, or an entry is on a version that matches neither key,
the vault stays off and `vault.json` is left byte for byte as it was.

**Cloud KMS is the later upgrade**: a master-key version whose wrap and
unwrap are KMS calls, adopted by this same re-wrap. It needs a service-account
credential and Or's `gcloud`, so it is its own issue.

## "sealed without a key"

`vault: unwrap refused client=<ClientID>: sealed without a key` (or `create`)
means the account's partition already holds rows sealed with a key that
`vault.json` no longer has: the file was lost, or restored from a copy older
than the account's entry. Identity refuses to make a new key for it (a new key
would open none of those rows) and answers 503, so that account's syncs write
nothing.

Look the ClientID up: `docker compose exec identity grep -c '<ClientID>'
/data/vault.json`. With no entry, restore `vault.json` from its backup as
"Restoring an older vault.json" says: stop identity first, since a running
identity's next save rewrites the file from memory and silently undoes the
restore. Never delete rows or make a key by hand.

`vault: unwrap probe failed …` means identity could not reach DynamoDB for
that check (or it took over 20 seconds). It answers 503 and tries again on the
next request.

## Restoring an older vault.json

Identity keeps the vault in memory and writes the whole file on every save, so
a file restored under a running identity is overwritten by its next save.
Always:

1. Stop identity: `docker compose stop identity`.
2. Keep a copy of the current file:
   `docker compose cp identity:/data/vault.json "vault-before-restore-$(date -u +%F).json"`.
3. Copy the backup in: `docker compose cp <backup>.json identity:/data/vault.json`.
   It must stay mode 0600 and owned by identity's user.
4. Remove the entries below, with identity still stopped.
5. Start identity: `docker compose start identity`, and check its log
   ("What a healthy start logs").

What a restore does:

- It loses the keys of accounts made since that copy: their rows can no longer
  be opened (they show up as "sealed without a key").
- It brings back the wrapped keys of accounts deleted since. Remove those:
  list the entries in the file, with their `created` times, and compare them
  with the accounts in `identity.json` (a ClientID is
  `hex(sha256("ngp-client-id|x:" + X id))`). Delete an entry when
  - no account in `identity.json` has its ClientID, or
  - its `created` time is before that account's `created_at`. The person
    deleted their account and signed up again with the same X account, so the
    ClientID is the same but the entry is the deleted account's old key.

  Edit the file with identity stopped, keeping it valid JSON, mode 0600.

## Rolling identity back

Until go-sync seals with these keys (#30), rolling identity back to a build
without the vault is safe: nothing has been sealed. Leave `vault.json` where
it is, so `cutover` and the keys survive for the next deploy. Once #30 has
shipped, an identity without the vault stops sync for every sealed account,
since go-sync can no longer get a key.

## Account deletion

Delete my account destroys the account's entry after go-sync's wipe and before
the account record (`docs/runbooks/account-deletion.md`). Destroying needs no
master key, so it works with the vault off. If it fails, the person sees a
plain "storage error" (500); identity logs `account deletion: destroy vault
entry: …`; the account stays, and the same retry finishes it.

A destroyed entry is gone from the file. The disk may keep its old blocks
until they are reused, and a full disk copy holds the master key too: a
snapshot that holds both an old `vault.json` and the master key can still
open that account's old rows (ADR 0010).

## Checking it by hand

In a local stack with `DEV_MODE=1`. The listener is not published, so the
requests run inside the identity container (Alpine: `sh`, `grep` and busybox
`wget`, no `curl`):

1. Seed an account; the answer's access token carries `dev`:

   ```sh
   docker compose exec identity wget -qO- --post-data '{"x_id":"dev1"}' http://localhost:8300/dev/seed
   ```

2. Ask for its key:

   ```sh
   docker compose exec identity sh -c 'wget -qO- --header "Authorization: Bearer $VAULT_INTERNAL_SECRET" --post-data "{\"token\":\"<access token>\"}" http://localhost:8302/vault/unwrap'
   ```

   It answers 200 with `client_id`, `key`, `expires_in` and `sealed`. Do not
   paste the key anywhere.
3. Remove the device on the account page and ask again: `wget` reports
   `403 Forbidden` (the body is `{"error":"device"}`).
4. Delete the account: `docker compose exec identity grep -c '<client_id>'
   /data/vault.json` prints 0.
