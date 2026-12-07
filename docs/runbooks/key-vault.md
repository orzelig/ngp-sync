# The key vault

Identity keeps one data key per account in `vault.json`, beside `DATA_FILE`
on the `identity_data` volume (`/data/vault.json` in the container). Each key
is wrapped by `VAULT_MASTER_KEY`, which only identity's environment holds.
go-sync asks for a key on `POST http://identity-backend:8302/vault/unwrap`, with
`VAULT_INTERNAL_SECRET` and the device's own sign-in, and seals every synced
item with it (`gosync/0003-ngp-seal.patch`, "go-sync and the sealed rows"
below). Design:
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
- `vault listening on identity-backend:8302 (compose network only)`: the
  listener binds the backend network's address only ("The networks" below)

## The networks

Compose has two networks
([ADR 0018](../adr/0018-internal-routes-live-on-a-backend-compose-network.md)).
Neither is `internal`, because identity reaches X for sign-in.

| Network | Services on it | What crosses it |
|---|---|---|
| `edge` | `caddy`, `gosync`, `identity` | Caddy's proxying to `gosync:8295` and `identity:8300` |
| `backend` | `gosync`, `identity`, `dynamo`, `redis`, `dynamo-init` | the vault (`:8302`), go-sync's admin endpoint (`:8296`), DynamoDB and Redis |

The `gosync-test` services name no network and stay on compose's `default`.

**Caddy is on `edge` only**, and it drops `NET_RAW`. It has no route to
`backend`, so it cannot reach `:8296`, `:8302`, DynamoDB or Redis.

**`:8296` and `:8302` answer on `backend` only.** A service on two networks
resolves by its service name to an address on either one, so each of the
two services has one alias that exists on `backend` only: `gosync-backend` and
`identity-backend`. go-sync's admin listener binds
`SYNC_ADMIN_ADDR=gosync-backend:8296`, and identity's vault binds
`VAULT_ADDR=identity-backend:8302`. Each name resolves once, at start, to the
container's own backend address. The two services call each other only by
these names (`VAULT_URL=http://identity-backend:8302`,
`SYNC_ADMIN_URL=http://gosync-backend:8296`). `gosync:8296` and
`identity:8302` may resolve on `edge` and be refused, and `localhost` no longer
answers on either port.

A failed bind shows in the log:
- `vault listener stopped` in identity's log means every sync answers 503
  ("When every device gets 503").
- `ngp admin endpoint stopped` in go-sync's log means Delete my account,
  forget and seal-idle fail, while sync goes on.

### Deploying and undoing it

This change builds no image. On the VM:

```sh
docker compose --profile prod up -d --no-build
```

That recreates the containers on the new networks. The old `default` network
is left behind, and `docker network prune` removes it. To undo, put the
previous `docker-compose.yml` back and run the same command. Undoing it is a
compose change, not a go-sync build rollback, so "No rollback" below does not
apply to it.

### Checking it after a deploy

1. `docker compose --profile prod config` shows `caddy` on `edge` only;
   `gosync` and `identity` on both, with their aliases under `backend`; and
   `dynamo`, `redis` and `dynamo-init` on `backend` only.
2. The listeners bound the backend addresses, and neither logs `stopped`
   after it:

   ```sh
   docker compose logs gosync | grep "ngp admin endpoint"    # listening, addr gosync-backend:8296
   docker compose logs identity | grep "vault listening"     # identity-backend:8302
   ```

3. Caddy cannot reach either port:

   ```sh
   docker compose exec caddy wget -qO- -T 3 gosync:8296              # fails to connect
   docker compose exec caddy wget -qO- -T 3 identity:8302            # fails to connect
   docker compose exec caddy wget -qO- -T 3 gosync-backend:8296      # bad address
   docker compose exec caddy wget -qO- -T 3 identity-backend:8302    # bad address
   ```

4. `docker compose exec caddy grep CapEff /proc/1/status` has bit 13
   (`NET_RAW`, `0x2000`) clear. ngp.one, sync.ngp.one and id.ngp.one answer
   over 443.
5. A browser syncs. Removing a device works, and seal-idle answers, run with
   its address below.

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
restore. Never delete rows or make a key by hand. When no `vault.json` backup
has the entry (its key was made after the newest one), see "Recovering an
account", (c), below.

`vault: unwrap probe failed …` means identity could not reach DynamoDB for
that check. It answers 503 and tries again on the next request, and, like a
probe out of time (below), keeps in memory how far it got, so the next request
carries on from there rather than starting the partition over.

`vault: unwrap probe out of time client=<ClientID>: the next request carries
on` (or `create`) means the account's partition is too big to search in one
20-second attempt. That is progress, not a fault: identity answers 503, keeps
in memory how far it got, and the next request for that ClientID carries on
from there (ADR 0016). After enough retries the search reaches the end and the
key is made; a partition that needs N times 20 seconds needs about N tries,
spaced by the browser's back-off. Two things restart the search from the
beginning: any identity restart, and, for the first 16 minutes after identity
starts, every attempt (none keeps a cursor then, since a key from before the
restart may still be sealing rows). So after a restart a big account's first
sync can stay at 503 for 16 minutes plus its N tries. Nothing to do unless it
never ends; then look for `probe failed` lines for the same ClientID.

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

go-sync now seals with these keys (`gosync/0003-ngp-seal.patch`), and it
needs identity's vault for every sync request. Rolling identity back to a
build without the vault stops sync for every account: go-sync answers 503,
since it can no longer get a key. Roll identity back only together with a
plan for go-sync, and never delete `vault.json`: it holds the only keys that
open the sealed rows.

## Account deletion

Delete my account destroys the account's entry after go-sync's wipe and before
the account record (`docs/runbooks/account-deletion.md`). go-sync's wipe first
drops the account's keys and waits, at most 10 seconds, for that account's
sync requests in flight, so no sealed row lands after the wipe and outlives
the entry (ADR 0012). Destroying needs no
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
   docker compose exec identity sh -c 'wget -qO- --header "Authorization: Bearer $VAULT_INTERNAL_SECRET" --post-data "{\"token\":\"<access token>\"}" http://identity-backend:8302/vault/unwrap'
   ```

   It runs from the identity container, by the backend name: `localhost` does
   not answer on 8302.

   It answers 200 with `client_id`, `key`, `expires_in` and `sealed`. Do not
   paste the key anywhere.
3. Remove the device on the account page and ask again: `wget` reports
   `403 Forbidden` (the body is `{"error":"device"}`).
4. Delete the account: `docker compose exec identity grep -c '<client_id>'
   /data/vault.json` prints 0.

## go-sync and the sealed rows

go-sync seals every synced item before it writes it (`gosync/0003-ngp-seal.patch`,
[ADR 0012](../adr/0012-go-sync-seals-in-a-datastore-wrapper-and-fails-closed.md)):
a row's `Specifics` starts with the 5-byte magic `00 4E 47 53 01`, and the row
has no `Name` or `NonUniqueName`. go-sync asks this vault for the account's
key on a sync request, keeps it in memory for at most 15 minutes, and never
writes it anywhere. The server holds the keys and can read synced data.

In a copy of the sync table or of Redis on its own, the rows sealed so far
show only ciphertext for their contents and titles. What such a copy still
shows readable:

- rows not sealed yet: an account's older rows until its next sync seals
  them, and the partitions `seal-idle` leaves (`skipped`, `unsealed`,
  `partly_sealed`, `orphans`);
- each row's `ClientID` and `ID`, and every attribute but `Specifics`,
  `Name` and `NonUniqueName`: versions, times, the data type, the parent, the
  position, the deleted and folder flags, the originator IDs and the
  server-defined tags;
- the client-tag hashes, in rows and in the `Client#` tag items: an unsalted
  SHA-1 of inputs that can often be guessed;
- the tag, count and marker items, and Redis's counts and times.

### Deploying it

`$NAME` is the VM's name, as in `provision/gcloud.sh`. Commands marked "on the
VM" run in `~/ngp-sync` there (`gcloud compute ssh "$NAME"`). Copy the checkout
to the VM as usual (`gcloud compute scp --recurse . "$NAME:~/ngp-sync"`), but
**never build go-sync on the VM**: a Go build starves the 1 GB e2-micro (502s
and timeouts), and a build that fails leaves sync down. Do not run
`vm-setup.sh` or `docker compose up --build` for this deploy.

0. **Before the deploy, time identity's probe on the largest partitions.**
   Read-only, at a quiet time, on the VM. The first sync of each account after
   the deploy makes identity search the account's whole partition for a sealed
   row before it makes a key, 20 seconds an attempt (`vaultProbeTimeout`), and
   an attempt out of time answers 503 and the next carries on where it
   stopped (ADR 0016). Find the ten largest partitions, then time the
   probe-shaped query on each:

   ```sh
   docker compose run --rm --entrypoint aws dynamo-init dynamodb scan \
     --endpoint-url http://dynamo:8000 --table-name client-entity-dev \
     --projection-expression ClientID --query 'Items[].ClientID.S' --output text \
     | tr '\t' '\n' | sort | uniq -c | sort -rn | head
   docker compose run --rm --entrypoint sh dynamo-init -c 'time aws dynamodb query \
     --endpoint-url http://dynamo:8000 --table-name client-entity-dev --select COUNT \
     --key-condition-expression "ClientID = :c" --filter-expression "begins_with(Specifics, :m)" \
     --expression-attribute-values "{\":c\":{\"S\":\"<ClientID>\"},\":m\":{\"B\":\"AE5HUwE=\"}}"'
   ```

   **What to expect:** a partition whose query takes T seconds (`real` in
   `time`'s output) gets its key after about T / 20 attempts, rounded up, each
   answered 503 until the last, and none of them keeps its place in the
   first 16 minutes after identity starts. Note the accounts over 20 seconds:
   their sync stays at 503 for a while after the deploy, and the log shows
   `probe out of time` lines for them until it ends. That is not a reason not
   to deploy.
1. **Identity first**, with the vault ready: its log says `vault ready: …`
   ("What a healthy start logs"). `VAULT_INTERNAL_SECRET` is already in
   `.env`; go-sync reads the same value.
2. **Build go-sync's image on your Mac, and load it on the VM.**
   `gosync/Dockerfile` cross-compiles: its build stage runs on your Mac's
   platform and builds for the target's (`BUILDPLATFORM`, `TARGETARCH`). Build
   from a checkout at the commit you are deploying, so the image carries the
   same patches as the VM's checkout. `GO_SYNC_REF` defaults to the pinned ref;
   pass `--build-arg GO_SYNC_REF=…` only if the VM's `.env` names another.

   ```sh
   docker buildx build --platform linux/amd64 -t ngp-sync-gosync:0003 --load gosync
   docker save ngp-sync-gosync:0003 | gzip > gosync-0003.tar.gz
   gcloud compute scp gosync-0003.tar.gz "$NAME:~/"
   ```

   On the VM, keep the running image as the rollback image, then load the new
   one under the name compose uses (`docker compose images gosync` shows it):

   ```sh
   docker tag ngp-sync-gosync:latest ngp-sync-gosync:pre-0003
   gunzip -c ~/gosync-0003.tar.gz | docker load
   docker tag ngp-sync-gosync:0003 ngp-sync-gosync:latest
   rm ~/gosync-0003.tar.gz
   ```

   Nothing has stopped yet: the running container keeps its own image.
3. **Back up the sync table** before go-sync changes it. On the VM, stop
   go-sync so nothing writes while you copy, and copy the DynamoDB data out of
   its container:

   ```sh
   docker compose stop gosync
   docker compose cp dynamo:/data dynamo-before-seal
   ```

   **That backup holds readable rows.** Move it off the VM straight away,
   encrypted. From your own computer, with `age` (`brew install age`; it asks
   for a password, which you keep apart from the file):

   ```sh
   gcloud compute ssh "$NAME" -- 'tar -C ~/ngp-sync -czf - dynamo-before-seal' \
     | age -p -o "dynamo-before-seal-$(date -u +%F).tar.gz.age"
   age -d "dynamo-before-seal-$(date -u +%F).tar.gz.age" | tar -tzf - | tail -1
   ```

   The second command must list the archive to its end with no error. Only
   then delete the copy on the VM:

   ```sh
   gcloud compute ssh "$NAME" -- 'rm -rf ~/ngp-sync/dynamo-before-seal'
   ```

   **Set the date to delete your copy now:** put it in your calendar for 14
   days from today (`date -v+14d +%F` on a Mac). Delete it sooner, once
   sealing is confirmed (step 6).
4. **Then go-sync**, on the VM, from the loaded image and touching no other
   service:

   ```sh
   docker compose up -d --no-build --no-deps --force-recreate gosync
   ```

   Its log says `ngp seal: sealing is on`. It does not start, and logs why,
   when `VAULT_URL` or `VAULT_INTERNAL_SECRET` is missing, when the secret is
   shorter than 32 characters or equals `SYNC_JWT_SECRET` or
   `SYNC_ADMIN_SECRET`, or when `VAULT_MASTER_KEY` is in its environment.
   Until identity answers, every sync answers 503. If it does not start and no
   row is sealed yet, `docker tag ngp-sync-gosync:pre-0003
   ngp-sync-gosync:latest` and the same `up` command put the old go-sync back.
5. From then on every new write is sealed. An account's older rows are sealed
   in place after its next sync request, with no version change, so no device
   downloads anything again. Then the account is marked `sealed` in
   `vault.json`, and from then on a row without the magic fails its sync.
6. **Confirm**: count rows (below). **Once the sealed count is above zero,
   retire the rollback image at once**, on the VM:
   `docker image rm ngp-sync-gosync:pre-0003`, and delete any other copy of a
   go-sync image built without `0003`. From then on that build would send
   sealed bytes to devices and write readable rows into marked accounts ("No
   rollback" below). Watch the unsealed count go down, run `seal-idle`
   (below), then delete your copy of the backup from step 3.

### Counting rows

Run on the VM. The table is `client-entity-dev`; `AE5HUwE=` is the magic in
base64:

```sh
docker compose run --rm --entrypoint aws dynamo-init dynamodb scan \
  --endpoint-url http://dynamo:8000 --table-name client-entity-dev --select COUNT \
  --filter-expression 'attribute_exists(DataType) AND NOT begins_with(Specifics, :m)' \
  --expression-attribute-values '{":m":{"B":"AE5HUwE="}}'
```

`Count` is the number of unsealed rows. The same command without `NOT` counts
sealed rows. `seal-idle` is not a counting tool: it creates keys.

### Sealing accounts that do not sync: seal-idle

An account that never syncs again keeps readable rows until this runs. Run it
once after the deploy, and again while its answer says `"done":false`. Do not
restart go-sync during a run. The secret is read from the container's own
environment, so it is never typed:

```sh
docker compose exec gosync sh -c 'wget -qO- -T 1800 --header "Authorization: Bearer $SYNC_ADMIN_SECRET" --post-data "{}" http://gosync-backend:8296/admin/vault/seal-idle'
```

It runs from the gosync container, by the backend name: `localhost` does not
answer on 8296.

It answers with nine counts and `done`, and logs the same counts at the end of
every run (`docker compose logs gosync | grep seal-idle`), so a run whose
`wget` gave up can still be read:

| Count | Meaning | What to do |
|---|---|---|
| `sealed_and_marked` | Sealed and marked in this run | Nothing |
| `marked_only` | Already sealed; marked, or marked before | Nothing |
| `skipped` | Has a key and unsealed rows | Its next sync finishes it |
| `partly_sealed` | Some rows sealed, some not; ClientID in the log | Look the ClientID up in `vault.json` ("sealed without a key" above). With an entry, its next sync finishes it. With none, restore `vault.json` |
| `unmarked` | Sealed, but the mark failed | Run again |
| `unsealed` | Got a key and 15 minutes were not enough; ClientID and rows left in the log | Only its own next sync finishes it. Its rows stay readable in the table until then |
| `sealed_without_key` | Every row sealed, no entry in `vault.json` | Restore `vault.json` from its backup. Never make a key |
| `errors` | Identity answered 503, or DynamoDB failed | Read both logs, run again |
| `orphans` | No account owns the partition (a Brave-style token's, for one); ClientID in the log | Its rows stay as they are |

Other answers: 409, a run is already going; 502, identity did not answer or
refused `SYNC_ADMIN_SECRET`; 401, the secret is wrong. On any answer but 200,
busybox `wget` prints only `server returned error: HTTP/1.1 …` and drops the
body, so read the counts so far from the log line `ngp seal: seal-idle run
ended` (`docker compose logs gosync | grep seal-idle`). The run never asks identity to open an existing key, and it stops
starting new accounts 10 minutes after it began.

### No rollback

Once any row is sealed, go-sync must not go back to a build without `0003`:
that build would send sealed bytes to devices as broken items, and write
readable rows into accounts marked sealed, whose sync then answers 500. This
is why deploy step 6 retires the `pre-0003` image as soon as the sealed count
is above zero. Check the sealed count before any go-sync rollback.
`NGP_SEAL=off` does not help either: this build refuses sealed rows with
sealing off, and compose never sets it for `gosync`.

Restoring the sync table from a backup taken before sealing puts rows without
the magic into marked accounts, and their sync then answers 500 (recovery (a)
below). That is one more reason to delete that backup once sealing is
confirmed.

### When every device gets 503

go-sync's log says which:

- `identity's vault did not answer`: identity is down or restarting.
- `identity's vault is unavailable`: the vault is off ("vault is off" above),
  or the account is sealed without a key.
- `identity refused go-sync's VAULT_INTERNAL_SECRET; the two containers
  disagree`: they were started with different `.env` values. Restart both
  from the same `.env`.

`the device went away during unwrap` is not a fault: the device closed its
request while identity was still answering. One account's requests also get
503, for up to 10 seconds plus the wipe itself, while its account deletion
runs.

### When one account gets 500

go-sync logs `ngp seal: a sealed row does not open` or `ngp seal: the magic is
missing in a sealed account`, with the ClientID and the item ID. The table
was written by something other than go-sync, or restored from an older copy.
Nothing of that request reaches the device, and it writes nothing. One such
row fails every GetUpdates of the account, so a new device cannot join it.
Recover with (a) or (b) below.

### Recovering an account

Each recovery is done on the VM, with the ClientID from go-sync's log
(`docker compose logs gosync | grep '<ClientID>'`). Rehearse each one in a
local stack (below) before you need it. `ddb` is a shell function for the
table's command (it works in bash and zsh):

```sh
ddb() { docker compose run --rm --entrypoint aws dynamo-init --endpoint-url http://dynamo:8000 dynamodb "$@"; }
```

**(a) Rows without the magic in a marked account** (`the magic is missing in
a sealed account`), for example after rows were restored from the pre-seal
backup. The fix is to unmark the account, so that its next sync seals those
rows in place and marks it again:

1. Stop both, so neither keeps the mark in memory:
   `docker compose stop gosync identity`.
2. Remove `sealed` from the account's entry, keeping a copy of the file
   first:

   ```sh
   docker compose cp identity:/data/vault.json vault-before-unmark.json
   docker run --rm -i ghcr.io/jqlang/jq:1.7.1 'del(.keys["<ClientID>"].sealed)' \
     < vault-before-unmark.json > vault-unmarked.json
   chmod 600 vault-unmarked.json
   docker compose cp vault-unmarked.json identity:/data/vault.json
   ```

   With several accounts, repeat the `del(…)` for each ClientID, in one jq
   expression joined by `|`.
3. Start both: `docker compose start identity`, wait for `vault ready`, then
   `docker compose start gosync`.
4. The account's next sync is served, and its pass seals the rows and marks
   it again. Count its unsealed rows until `Count` is 0:

   ```sh
   ddb query --table-name client-entity-dev --select COUNT \
     --key-condition-expression 'ClientID = :c' \
     --filter-expression 'attribute_exists(DataType) AND NOT begins_with(Specifics, :m)' \
     --expression-attribute-values '{":c":{"S":"<ClientID>"},":m":{"B":"AE5HUwE="}}'
   ```
5. Delete `vault-before-unmark.json` and `vault-unmarked.json` from the VM.

**(b) A sealed row that does not open** (`a sealed row does not open`).
First rule out a wrong vault entry: if `vault.json` was restored, or the
account was deleted and made again, compare the entry's `created` with the
account's `created_at` in `identity.json`. An entry older than the account is
the deleted account's key, and the fix is the right entry, from the newest
backup or snapshot that has one created after the account (as in (c)), not a
change to the table. Otherwise no key opens the row. It is lost on the
server, and devices keep their own copy. Remove that one row, with go-sync
stopped, keeping its bytes (it is ciphertext) for 14 days:

```sh
docker compose stop gosync
ddb get-item --table-name client-entity-dev --consistent-read \
  --key '{"ClientID":{"S":"<ClientID>"},"ID":{"S":"<ID>"}}' > "bad-row-<ID>.json"
ddb delete-item --table-name client-entity-dev \
  --key '{"ClientID":{"S":"<ClientID>"},"ID":{"S":"<ID>"}}' \
  --condition-expression 'begins_with(Specifics, :m)' \
  --expression-attribute-values '{":m":{"B":"AE5HUwE="}}'
docker compose start gosync
```

This is the one row deletion by hand this runbook allows. Repeat it for each
ID the log names; the account's next sync names the next one, if any.

**(c) An account whose key was made after the newest `vault.json` backup,
after a restore** (identity logs `sealed without a key`, the account gets
503). The key is not in any `vault.json` backup, but the nightly disk snapshot
(`provision/gcloud.sh`, 14 days) holds `/data/vault.json` too. Take the entry
from the newest snapshot made after the key's creation:

1. Find the snapshot, make a disk from it and attach it to the VM, read-only:

   ```sh
   gcloud compute snapshots list --sort-by=~creationTimestamp
   gcloud compute disks create vault-recover --source-snapshot <snapshot> --zone <zone>
   gcloud compute instances attach-disk "$NAME" --disk vault-recover --device-name vault-recover --mode ro --zone <zone>
   ```

2. On the VM, read the entry from the snapshot's file:

   ```sh
   sudo mkdir -p /mnt/vault-recover
   sudo mount -o ro,noload /dev/disk/by-id/google-vault-recover-part1 /mnt/vault-recover
   sudo cat /mnt/vault-recover/var/lib/docker/volumes/ngp-sync_identity_data/_data/vault.json \
     | docker run --rm -i ghcr.io/jqlang/jq:1.7.1 '.keys["<ClientID>"]'
   ```

   With no entry, go back one snapshot. Check its `v`: if the master key has
   been rotated since, the entry needs `VAULT_MASTER_KEY_OLD` set to that
   version's key, as after a restore ("Rotating the master key", step 7).
3. Stop identity, copy the file out, add the entry, copy it back, start
   identity, as in (a). Use `.keys["<ClientID>"] = <entry>` in place of the
   `del(…)`, with the entry pasted exactly.
4. Unmount, detach and delete the disk:
   `sudo umount /mnt/vault-recover`, then
   `gcloud compute instances detach-disk "$NAME" --disk vault-recover --zone <zone>` and
   `gcloud compute disks delete vault-recover --zone <zone>`.

If no snapshot has the entry, the account's synced data on the server is
lost, and no new key can be made for it while its sealed rows remain.
The person deletes their account on the account page (the wipe removes the
rows) and signs in again. Their devices keep their local copies and upload
them again once sync is on.

**Rehearsing**, in a local stack with an account that has synced and is
marked (`docker compose exec identity grep '"sealed"' /data/vault.json`):

- (a): make one of its rows readable, then expect 500 and recover:
  `ddb update-item --table-name client-entity-dev --key '{"ClientID":{"S":"<ClientID>"},"ID":{"S":"<ID>"}}' --update-expression 'SET Specifics = :p' --expression-attribute-values '{":p":{"B":"Cg=="}}'`.
- (b): give one row the magic and bytes that do not open:
  the same command with `{":p":{"B":"AE5HUwEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`.
- (c): with identity stopped, remove the account's entry from `vault.json`
  (`del(.keys["<ClientID>"])`), keep the removed entry in a file standing in
  for the snapshot, start identity, expect 503, and add it back as step 3
  says.

Find a row's ID with `ddb query --table-name client-entity-dev
--key-condition-expression 'ClientID = :c' --filter-expression
'attribute_exists(DataType)' --expression-attribute-values
'{":c":{"S":"<ClientID>"}}' --query 'Items[].ID.S' --output text`.

### Removing a device

Identity tells go-sync to forget the account's cached keys after a device is
removed (`POST gosync-backend:8296/admin/vault/forget`), so the removed device's next
sync is refused. If that call fails, identity logs `device removal: go-sync
did not forget the account's keys`, the removal still stands, and the key
lapses within 15 minutes.

### A limit

Sealing rewrites rows through DynamoDB. The database file under `dynamo_data`
can keep old bytes in freed pages until they are reused, so a copy of that
file taken soon after sealing can still hold readable fragments.
