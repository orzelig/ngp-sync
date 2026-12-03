# 0014. Web sign-ins are server records with a renewing cookie

- **Status:** accepted
- **Date:** 2026-12-03

## Context

Before this change the id.ngp.one sign-in was stateless. The `ngp_session`
cookie carried the X id and an expiry, HMAC-signed with `SYNC_JWT_SECRET`, and
it lasted 30 days. Nothing on the server could revoke one sign-in. The only
lever was rotating the secret, which also wipes every user's sync data.

Or's approved Terms and Privacy update (request D, ngp-sync#25) asks that
someone who signs in to NGP on the web stays signed in until they log out or
remove that sign-in on their account page. At intake zelig chose server-side
sign-in records, listed on the account page with Remove. Control added the
following: the cookie carries a random sign-in ID, every request checks that
its record exists, and a record holds only the login time, the day it was last
used and a browser label. Account deletion removes them all, and the privacy
page stays true.

Browsers cap a cookie's lifetime (Chrome: 400 days), so "until you log out" has
to mean a cookie that is set again while it is in use.

## Decision

- **Each web sign-in is a record** in `identity.json`, under `web_sign_ins`,
  keyed by the SHA-256 hex of a random 32-byte sign-in ID. A record holds `x_id`,
  `login_at` (when X login finished, UTC, whole seconds, never changed),
  `last_used` (a UTC day, `2026-12-03`) and `label`. The label is
  `browserLabel`'s `<browser>` or `<browser> on <OS>`, from a fixed set. **It
  never holds an IP address or any part of the User-Agent.**
- **The cookie is `__Host-ngp_session`**: Secure, `Path=/`, no `Domain`,
  HttpOnly, `SameSite=Lax`. On a plain-http local stack, where browsers refuse
  the prefix, it is `ngp_session`. Its value is `<b64url(msg)>.<b64url(sig)>`,
  with `msg = <sign-in ID>|<login unix>`, signed under the prefix
  `ngp-web-signin|`. It carries no X id and no expiry.
- **A request is signed in** when the signature holds, the record exists and is
  not idle, the cookie's login time equals the record's `login_at`, and
  `currentAccount` (ADR 0008) accepts it. `sessionXID` makes these checks and
  writes nothing.
- **The cookie renews.** `App.withSession` wraps the mux. For a valid sign-in it
  moves `last_used` to today, and when the day changed it sets the cookie again
  with the same value and a fresh 400 days. It does this at most once a day, and
  the login time never moves. A record unused for more than 400 days is treated
  as gone, and the janitor deletes it. An account keeps at most 50 records, and
  one more drops the least recently used.
- **A response that carries the cookie is never cacheable.** When
  `withSession` sets a cookie (a renewal, or expiring a leftover
  `ngp_session`), the response goes out with `Cache-Control: private,
  no-store`, whatever the handler set: `GET /avatar/{xid}` is public for a day,
  and a shared cache must never keep a working sign-in. The account page,
  which lists the sign-ins and holds the CSRF token, is always `no-store`.
- **Revocation needs no secret rotation.** Log out, Remove
  (`POST /account/signin/remove`), Sign out everywhere
  (`POST /account/signin/remove-all`) and Delete my account delete records, and
  a cookie whose record is gone is signed out on its next request. Sign out
  everywhere does not touch linked devices. Signing in again in a browser that
  holds a valid sign-in replaces it.
- **Add a phone reads the record's `login_at`** (`sessionLoginAt`), with
  `phoneLoginWindow` unchanged. This replaces ADR 0005's "login time is the
  cookie's expiry minus `sessionTTL`" and ADR 0008's "sessions are stateless
  and last 30 days". `currentAccount` stays.
- **The hand-off rule.** The cookie is host-only on id.ngp.one, and no other NGP
  host receives it. A surface off id.ngp.one that needs to know who is signed
  in sends the person through `id.ngp.one/login?next=`. The first surface that
  needs more gets its own design. A hand-off must keep the privacy page's
  sentence true: "NGP’s websites use one sign-in cookie … They set no other
  cookies". If a surface ever needs a cookie of its own, the privacy page
  changes first, with 14 days' notice if the change is material. zelig chose
  this on ngp-sync#25. It meets "every NGP surface shares it" because every
  surface that signs in lives on id.ngp.one (the account page, and the web
  viewer).
- **One cookie, set in one file.** Only `identity/session.go` sets a cookie, and
  no response sets one name twice. A test fails on `SetCookie(` or
  `Set-Cookie` in any other non-test file under `identity/`.
  `site/index.test.js` fails on `document.cookie`, a script `src`, an
  `iframe`, or an off-host `img` or `link` in `site/*.html`, and on a Caddyfile
  that names a cookie.
- **Old cookies are signed out once.** An old-format cookie has no record, so it
  is refused, and the person logs in with X once more. Under https, a leftover
  `ngp_session` is expired on the next request.
- **The privacy wording** is zelig's, on ngp-sync#25. It adds a Web sign-ins
  bullet after Devices, and the Your choices line becomes "remove devices and
  web sign-ins, sign out everywhere, and log out". The cookie sentence is
  unchanged. **It is not material** (ADR 0009: the merge day, no What changed
  note). A web sign-in record is the browser counterpart of the existing
  Devices entry and holds less: no IP and no raw user agent. It is kept only to
  run the feature, the person can see and remove it, and it expires. Nothing
  reaches users before Or deploys identity. If Or calls it material, it can
  still be posted 14 days ahead before the deploy.

## Deploy and rollback

- **Deploy.** `identity.json` gains `web_sign_ins`. A file without it loads
  unchanged, and nothing is rewritten at start. Everyone signed in on the web
  is signed out once and logs in with X again. Linked devices and sync are not
  affected. No new environment variable is needed, and `SYNC_JWT_SECRET` is not
  rotated.
- **Rollback.** A build from before this ADR drops `web_sign_ins` on its next
  save and reads only `ngp_session`, so a `__Host-ngp_session` left in a
  browser is ignored and people log in once more. Rolling forward again signs
  them out once more, and `withSession` expires the old build's leftover
  `ngp_session`. No synced data is involved either way.

## What this rules out

- **`Domain=ngp.one`.** Every subdomain, sync.ngp.one and any future one
  included, would receive a working sign-in. None of them could check it
  without identity, and a misconfigured or taken-over subdomain would hold
  one.
- **Keeping old cookies alive until they expire.** That would leave up to 30
  days of sign-ins that are not listed and that Remove cannot revoke.
- **Renewing inside `sessionXID`.** It would need the response writer in a
  function the web viewer uses as a pure check, and every caller would have to
  remember it. The wrapper renews in one place.
- **Storing the last-used time to the second.** That means one save per request,
  and it keeps more than control asked for.
- **Storing the IP address or the User-Agent.** The privacy page's bullet says
  a record doesn't include the IP address. Storing more changes that bullet
  first, with Or's approval.

## What would make this worth revisiting

- A signed-in surface that is not on id.ngp.one, or one that needs a cookie of
  its own. Either one triggers the hand-off rule's own design, and the privacy
  page comes first.
- Browsers changing the cookie lifetime cap. If it falls below a day,
  renewing at most daily no longer keeps a sign-in alive.
- The store moving off one JSON file, where a daily touch per sign-in would
  cost more than it does now.
