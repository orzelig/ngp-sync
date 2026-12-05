# 0017. go-sync is checked in its own workflow

- **Status:** accepted
- **Date:** 2026-12-05

## Context

go-sync is Brave's, built from `gosync/Dockerfile` with the numbered patches
under `gosync/` applied in order (`0001` JWT auth, `0002` account deletion,
`0003` the sync data lock). Until now nothing checked those patches
automatically: `make ci` checks only what a Linux computer can check without
Docker, and its tests need DynamoDB and Redis, which run in the compose test profile
(`docker compose --profile test run --rm gosync-test`). The crew's computers
and `openadlc-ci` have no Docker, so a crew change to `gosync/` was never run
before Or ran it by hand. At intake of ngp-sync#43, zelig chose to keep
`make ci` Docker-free and to check go-sync in GitHub Actions instead.

Since #37 the ref go-sync is built at is a pinned commit, not `master`: it is
`gosync/Dockerfile`'s `ARG GO_SYNC_REF=`, and both of `docker-compose.yml`'s
`${GO_SYNC_REF:-…}` defaults name the same commit. Compose evaluates every
`${VAR:?}` in the file, whatever the profile, so the test profile cannot start
without the four production secrets' names set, even though no service it
starts reads them.

## Decision

- go-sync's patches are checked in `.github/workflows/gosync.yml`, never in
  `make ci`. `make ci`, the `Makefile` and `ci.yml`'s `ci` job are unchanged.
- The workflow has two jobs. `gosync patches` reads the ref, clones
  brave/go-sync, applies every `gosync/NNNN-*.patch` in name order with
  `git apply --check` then `git apply --index`, and runs `go vet ./...` in the
  patched tree, with Go from `make setup` at the `Makefile`'s `GO_VERSION`. It
  needs no Docker. `gosync tests` runs the compose test profile and always
  tears it down afterwards.
- The checked ref is `gosync/Dockerfile`'s `ARG GO_SYNC_REF`. `gosync patches`
  fails when that line is missing, empty or repeated, and when a compose
  default differs from it, so nothing else holds a copy that could drift. A
  manual run can check another ref through the `go_sync_ref` input. The input
  is passed only through `env:` and must be a plain ref name.
- The checked patch list is `gosync/NNNN-*.patch`, and it must equal, in names
  and order, the patches the Dockerfile applies.
- `gosync tests` sets obviously fake values for `SYNC_JWT_SECRET`,
  `SYNC_ADMIN_SECRET`, `VAULT_MASTER_KEY` and `VAULT_INTERNAL_SECRET`. The
  workflow uses no repository secret, runs on `pull_request` (never
  `pull_request_target`), has `contents: read` only, and pins its one action
  by commit SHA.
- The test profile's DynamoDB (`gosync-test-dynamo`) runs on disk inside its
  container (`-sharedDb -dbPath /tmp`, no volume), as upstream go-sync's CI
  and production's dynamo do, not `-inMemory`: go-sync's tests expect each
  commit to get its own millisecond, and in memory a CI runner is fast enough
  for two to share one and come back out of order.
- The workflow runs on pull requests and pushes to `main` that touch
  `gosync/**`, `docker-compose.yml` or the workflow file, and on
  `workflow_dispatch`. Because it filters by path, its checks are additional,
  never required.

## What this rules out

- **Running go-sync in `make ci`**: the crew's computers and `openadlc-ci` have
  no Docker, and the merge line's required `ci` would turn red, or need Docker,
  for every change.
- **Hard-coding the ref in the workflow** (`master`, or the commit): a third
  copy that drifts from the Dockerfile, and `master` is not what the image
  builds.
- **`actions/setup-go`**: a second third-party action to pin and maintain, when
  `make setup` already provides the same Go.
- **One job that builds the image and vets inside it**: the patch check would
  need Docker, and the result would no longer say which patch failed.
- **Making the checks required**: a path-filtered check never reports on a pull
  request that does not touch those paths, so that pull request would wait for
  it forever.

## What would make this worth revisiting

The crew's computers or `openadlc-ci` gaining Docker, which would let `make ci`
run go-sync's tests itself; or the workflow dropping its path filter, which
would let its checks be made required.
