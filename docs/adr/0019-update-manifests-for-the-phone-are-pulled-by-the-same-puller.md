# 0019. Update manifests for the phone are pulled by the same puller

- **Status:** accepted
- **Date:** 2026-12-08

## Context

NGP Phone checks for updates against `https://ngp.one/update/android.json`
(ngp-phone#125). Its manifest has the same four fields and the same signed
text as the browser's `macos-arm64.json`
(`"ngp-update-manifest-v1\n" + version + "\n" + sha256 + "\n" + url + "\n"`),
but it is published as an asset of `orzelig/ngp-phone-releases`, signed with
the phone's own ed25519 key, and versioned `MAJOR.MINOR.PATCH`, each part 0 to
99. ADR 0001 named "a second platform's manifest" as the reason to revisit the
puller; this extends it and replaces nothing in it. The signed text names no
platform, so only the keys keep one platform's manifest from passing as the
other's.

## Decision

- The phone's manifest is a second pinned source in the same
  `identity/cmd/manifest-pull`, run by the same systemd unit and timer, and
  installed into the same `/var/lib/ngp-update`, which Caddy already serves.
- Each source has its own repository, asset name, ed25519 key and version
  rule, all constants in `main.go`:
  `macos-arm64.json` from `orzelig/ngp-releases` with key `cb0a6ad9…85b6` and
  `<a>.<b>.<c>.<d>-ngp.<n>`, and `android.json` from
  `orzelig/ngp-phone-releases` with key `10142f1a…7307` and `MAJOR.MINOR.PATCH`.
  No flag, environment variable or token can change any of them, and a source
  never parses with another's version rule.
- The sources are independent: each has its own 60-second context, temp-file
  pattern and log line (`manifest-pull: <asset>: …`), and a failure in one
  never stops or touches the other. The run fails if any source failed, so the
  unit shows failed while the phone has no release, even though the browser's
  manifest is updating.
- `android.json` has no seed: nothing in `site/update/` or `vm-setup.sh`
  creates it, and ngp.one answers 404 for it until the puller installs the
  first signed phone cut.

## What this rules out

- **A second systemd unit and container for the phone.** Independent by
  construction, but two units, two timers and two first pulls in
  `vm-setup.sh` for the same binary. Per-source contexts and never stopping at
  a failure give the same independence.
- **One key for both platforms.** A phone key could then sign a browser
  update, and the reverse, since the signed text has no platform in it.
- **Exiting 0 while the phone has no release.** It would keep the unit green
  before the first cut, but would hide a broken phone source later.
- **Seeding `android.json`.** There is no signed phone manifest to seed with,
  and an unsigned or made-up one would be served to phones.

## What would make this worth revisiting

- A third platform, or a source whose release cadence or failure mode makes
  one shared unit result misleading.
- A signed text that names the platform, which would make separate keys no
  longer the only thing keeping the platforms apart.
- A version 2 of the signature format.
