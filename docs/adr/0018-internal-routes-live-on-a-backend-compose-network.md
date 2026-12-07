# 0018. Internal routes live on a backend compose network

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Until now, every service in `docker-compose.yml` shared compose's one
`default` network, Caddy included. go-sync and identity sent their secrets
across it in clear HTTP: data keys, access tokens, `VAULT_INTERNAL_SECRET` and
`SYNC_ADMIN_SECRET`. Those calls go to go-sync's admin endpoint on `:8296`
(ADR 0008) and identity's vault on `:8302` (ADR 0010, ADR 0015). The
unauthenticated DynamoDB and Redis sat on the same network. Both listeners
bound every interface, so anything on that network, Caddy included, could
open a connection to them.

Caddy has to stay on a network with go-sync and identity, because it proxies
`gosync:8295` and `identity:8300`. A compose network cannot filter by port, so
a second network alone would not stop Caddy connecting to `:8296` and `:8302`.
Both listen addresses were already environment variables (`SYNC_ADMIN_ADDR`
in `gosync/0002-ngp-account-delete.patch`, `VAULT_ADDR` in
`identity/vault_http.go`). Binding them to one network's address needs no Go
change and no new go-sync patch. zelig chose to bind them on ngp-sync#42.

## Decision

- **Compose has two networks, `edge` and `backend`, and neither is
  `internal`.**
  - `edge` holds `caddy`, `gosync` and `identity`.
  - `backend` holds `gosync`, `identity`, `dynamo`, `redis` and `dynamo-init`.
  - The `gosync-test` services stay on compose's `default`.
- **Caddy is on `edge` only and drops `NET_RAW`** (`cap_drop: [NET_RAW]`).
- **DynamoDB and Redis are on `backend` only.**
- **`:8296` and `:8302` bind a backend-only alias.**
  - `gosync` has the alias `gosync-backend` and `identity` has
    `identity-backend`, both declared under `backend` only.
  - Compose sets `SYNC_ADMIN_ADDR=gosync-backend:8296` and
    `VAULT_ADDR=identity-backend:8302`. Each name resolves once, at start, to
    the container's own backend address, so each listener answers on
    `backend` only.
- **go-sync and identity call each other only by those aliases**
  (`VAULT_URL=http://identity-backend:8302`,
  `SYNC_ADMIN_URL=http://gosync-backend:8296`). The service names resolve on
  either network, and on `edge` the two ports are refused.
- **The published ports are a fixed set of five**: `127.0.0.1:8295`,
  `127.0.0.1:8300`, `127.0.0.1:8301`, `80` and `443`.
- `identity/compose_networks_test.go` checks all of this, reading the compose
  file as text. Each service's `networks:` block keeps the long mapping form.

This narrows "on the compose network only" in ADR 0008 and ADR 0010 to the
`backend` network. It does not replace either ADR.

## What this rules out

- **Networks only, without binding the listeners.** The traffic would leave
  Caddy's network, but Caddy could still connect to `:8296` and `:8302`, with
  only the secrets gating them. zelig did not choose it.
- **Static addresses** (an `ipam` subnet, `ipv4_address`, and binding the
  literal IP). It needs no name lookup at start, but it hard-codes a subnet
  that can collide with one Docker or the VM already uses, and it puts
  addresses in the runbooks.
- **`backend` as `internal: true`.** It would change which network carries
  outbound traffic, and no one on the crew can run it to check. If it is
  wanted, it is its own issue.
- **`localhost` for `:8296` and `:8302`.** Runbook commands run from the
  service's own container and use `gosync-backend:8296` or
  `identity-backend:8302`.

## What would make this worth revisiting

- Caddy, or any other public-facing service, needs to reach an internal
  route.
- Docker stops keeping bridge networks apart, or the deployment leaves
  compose.
- A listener's name lookup at start proves unreliable: its log says
  `stopped`, so the move would be to static addresses.
