# Update manifest puller (`ngp-manifest-pull`)

ngp.one/update/macos-arm64.json is what every NGP browser polls to decide
whether to update, and ngp.one/update/android.json is what NGP Phone polls
(ngp-phone#125). On the VM both are kept current by `ngp-manifest-pull`, a
systemd timer that runs a one-shot container every 15 minutes.

## Where the manifests come from

- **There are two sources, fixed in `identity/cmd/manifest-pull/main.go`**
  (ADR 0019). Repositories, asset names and keys are constants there; no
  flag, environment variable or token changes them.

  | Served file | Repository | Key (constant in `main.go`) | Version |
  |---|---|---|---|
  | `macos-arm64.json` | `orzelig/ngp-releases` | `pinnedPublicKeyHex`, `cb0a6ad9…85b6` | `<a>.<b>.<c>.<d>-ngp.<n>` |
  | `android.json` | `orzelig/ngp-phone-releases` | `phonePublicKeyHex`, `10142f1a…7307` | `MAJOR.MINOR.PATCH`, each part 0 to 99 |

- **Each run pulls both, the browser first.** For each, the puller takes the
  asset from `GET /releases/latest` of its repository, verifies its ed25519
  signature against that source's key, and installs it only if its version is
  strictly newer than the one served. It writes only the four signed fields
  (`version`, `url`, `sha256`, `sig`). A manifest signed with one platform's
  key never verifies for the other. The sources are independent: a failure in
  one never stops or touches the other.
- **What ngp.one serves is `/var/lib/ngp-update/<file>` on the VM.**
  `docker-compose.yml` mounts that directory read-only into Caddy over
  `/srv/ngp/update`. No deploy command touches it.
- **The tracked `site/update/macos-arm64.json` is only the seed** for an empty
  `/var/lib/ngp-update` on a fresh VM. A release no longer needs to commit the
  manifest to ngp-sync `main`. The file stays in the tree: it is the seed, and
  its directory is the mountpoint Caddy's mount lands on.
- **`android.json` has no seed.** Until the puller installs the first signed
  phone cut, ngp.one answers 404 for `/update/android.json`.
- `site/index.html` reads its download link and version from the served
  `/update/macos-arm64.json` when it loads, so a manifest this puller installs
  shows on the page with no edit. The link and version hard-coded in its markup
  are only the fallback, shown when the manifest cannot be read or is
  incomplete (ADR 0003). It does not read `android.json`.

## How it is installed

`sudo bash provision/vm-setup.sh` (run on every deploy) does all of it, and
each step is safe to repeat:

1. creates `/var/lib/ngp-update` (owned by uid 65532, the container's user)
   and seeds `macos-arm64.json` from the tracked file only when it is missing
   (never `android.json`);
2. builds the `ngp-manifest-pull:local` image from
   `identity/manifest-pull.Dockerfile`;
3. installs `provision/systemd/ngp-manifest-pull.{service,timer}` into
   `/etc/systemd/system/` and enables the timer;
4. runs the puller once. If that fails, setup prints
   `first manifest pull failed; ...`, then that run's `failed:` lines, which
   name the source, and carries on.

The timer is `OnCalendar=*:0/15` with `RandomizedDelaySec=2min`: a cut reaches
ngp.one within about 17 minutes.

Check it is scheduled:

```bash
systemctl list-timers ngp-manifest-pull.timer
```

## Did it run

```bash
journalctl -u ngp-manifest-pull -n 20
```

Each run logs one line per source, `macos-arm64.json` first, each naming its
source after the prefix (`<asset>` is `macos-arm64.json` or `android.json`):

| Line | Meaning |
|---|---|
| `manifest-pull: <asset>: installed <version> (was <old or none>) from release <tag>` | A newer manifest is now served |
| `manifest-pull: <asset>: current: serving <version>, release <tag> has the same` | Nothing to do |
| `manifest-pull: <asset>: kept <served>: release <tag> has older <version>` | The latest release is older than what is served; nothing changed |
| `manifest-pull: <asset>: failed: <reason>` | Nothing changed for that source; its served manifest is untouched |

The unit's result is **failed if either source failed**, and success only when
both lines are `installed`, `current` or `kept`. A failed unit does not mean the
other source did not update: read both lines.

Run it now: `sudo systemctl start ngp-manifest-pull.service`.

Compare what is served with what is on disk, for either file:

```bash
curl -s https://ngp.one/update/macos-arm64.json
cat /var/lib/ngp-update/macos-arm64.json
curl -s https://ngp.one/update/android.json
cat /var/lib/ngp-update/android.json
```

## Expected failures

- **`android.json: failed: latest release: HTTP 404 (orzelig/ngp-phone-releases has no release yet, or is not public)`**
  on every run until the first phone cut exists, and in the warning from
  `vm-setup.sh`'s first pull. Meanwhile `systemctl status ngp-manifest-pull`
  shows the unit failed on every run, while the `macos-arm64.json` line shows
  the browser's manifest updating normally. ngp.one answers 404 for
  `/update/android.json` until then; the phone's check is off until
  ngp-phone#125 anyway.
- **`release <tag> has no android.json asset`** (or `has no macos-arm64.json
  asset`) if the latest release of that repository lacks its manifest: for a
  moment during a cut, between the release being created and its asset being
  uploaded (the next run picks it up), or for a release published without one.
  The other source is unaffected.
- **`HTTP 403 (GitHub rate limit ...)`** or `HTTP 429`: each run makes up to
  four unauthenticated requests, two per source (16 an hour, against GitHub's
  60 per IP). If it persists, something else on the VM is using the API.

Any other `failed:` line — `bad signature`, `signature is N bytes`,
`manifest has no "..."`, `version ... is not ...`, `is a draft or prerelease` —
means that release's manifest is wrong, not the VM. It stays unserved; fix it on
the release side. A `bad signature` on `android.json` with a manifest that
verifies for the browser (or the reverse) means it was signed with the other
platform's key.

## Redeploy

Option (a) of ngp-sync#4 was chosen
([ADR 0001](../adr/0001-update-manifest-served-from-vm-only-directory.md)):
the served manifests live outside the copied checkout, so the usual deploy
(`gcloud compute scp --recurse . $NAME:~/ngp-sync`, then
`sudo bash provision/vm-setup.sh`) cannot put an older one back.

Check it after a redeploy:

1. Note the versions: `curl -s https://ngp.one/update/macos-arm64.json`, and
   the same for `android.json` once it is served.
2. Redeploy with `scp --recurse` and `vm-setup.sh`.
3. Run the `curl` again. The versions are the same, and match
   `cat /var/lib/ngp-update/<file>` on the VM, not the checkout's
   `site/update/macos-arm64.json`.

The redeploy that first brings ADR 0019 rebuilds `ngp-manifest-pull:local`;
until then the old image keeps pulling the browser's manifest only.

## Manual fallback

Kept until the puller is proven. It takes the manifest from the release, copies
it into the VM-only directory (not the checkout), and renames it into place so
the swap stays atomic. For the browser:

```bash
gh release download <tag> --repo orzelig/ngp-releases --pattern macos-arm64.json --dir /tmp/ngp-manifest
gcloud compute scp /tmp/ngp-manifest/macos-arm64.json $NAME:/tmp/macos-arm64.json
gcloud compute ssh $NAME -- 'sudo cp /tmp/macos-arm64.json /var/lib/ngp-update/.manual && sudo chmod 0644 /var/lib/ngp-update/.manual && sudo mv /var/lib/ngp-update/.manual /var/lib/ngp-update/macos-arm64.json'
```

For the phone, the same with `--repo orzelig/ngp-phone-releases` and
`android.json` in place of `macos-arm64.json`:

```bash
gh release download <tag> --repo orzelig/ngp-phone-releases --pattern android.json --dir /tmp/ngp-manifest
gcloud compute scp /tmp/ngp-manifest/android.json $NAME:/tmp/android.json
gcloud compute ssh $NAME -- 'sudo cp /tmp/android.json /var/lib/ngp-update/.manual && sudo chmod 0644 /var/lib/ngp-update/.manual && sudo mv /var/lib/ngp-update/.manual /var/lib/ngp-update/android.json'
```

`$NAME` is the VM's name, as in `provision/gcloud.sh`. The live one is
`ngp-sync`, in your GCP project (zone `us-central1-a`).

## Taking a release back

The puller never downgrades either file.

1. On GitHub, mark the bad release as a prerelease, or delete it, in its own
   repository (`orzelig/ngp-releases` or `orzelig/ngp-phone-releases`), so that
   `/releases/latest` is the good one again. Otherwise the next run installs
   the bad one again.
2. Install the older manifest with the manual fallback above.

## A re-cut under the same version is not picked up

An equal version is a no-op. Cut a new `ngp.N` (or, for the phone, a new
`MAJOR.MINOR.PATCH`) instead.

## Turning it off

```bash
sudo systemctl disable --now ngp-manifest-pull.timer
```

This stops both sources. The served manifests stay as they are. To go back to
serving the checkout's file entirely, also remove the
`/var/lib/ngp-update:/srv/ngp/update:ro` line from `docker-compose.yml` and run
`docker compose --profile prod up -d`; the checkout has no `android.json`, so
ngp.one would answer 404 for it.
