# 0013. The web viewer reads the sync table inside identity

- **Status:** accepted
- **Date:** 2026-12-05

## Context

On #27 Or picked the web viewer (ADR 0010, `docs/design/sync-data-lock.md`,
"Web sign-ins (#25) and the web viewer"). Someone signed in at id.ngp.one can
read four kinds of their synced data in any browser: bookmarks, history, open
tabs and the reading list. Passwords, payment data and every other type stay
off the web.

Since #30, go-sync seals each row's Specifics, Name and NonUniqueName with the
account's data key from identity's vault. So the viewer needs a key and the
rows. It also needs a way to decode Chromium's protobufs with no new
dependency, and it has to fail safely.

Six points were left open by #27. The design comment on ngp-sync#31 settled
them, and this record keeps them.

## Decision

- **Identity reads go-sync's table itself, read-only.** The viewer
  (`identity/viewer.go`, `identity/viewer_read.go`) asks DynamoDB only `Query`
  on `ClientIDDataTypeMtimeIndex` and `BatchGetItem`, 100 keys at a time. Any
  `UnprocessedKeys` are asked for again up to three times. go-sync stays the
  table's only writer (ADR 0008).
- **The viewer never creates a data key.** It asks the vault in process with
  `Vault.Get`, inside `Store.WithClientID`, and only after the sign-in check.
  `Vault.Get` only opens an existing entry. An account with no entry has no
  sealed rows, so its rows are read as they are. The viewer never calls
  `/vault/unwrap` or `/vault/create`. A key made here would make `seal-idle`
  answer 409 for the account and skip it for good (ADR 0012).
- **The list page asks for no key.** Its four counts are the account page's
  (`SyncSummary`, from `DataType` and `Deleted` only). They count rows, so
  "Bookmarks" includes folders and "Open tabs" includes closed tabs.
- **History and the reading list read one index page of 200 per view**, most
  recently changed first, with a Next link. Its `?after=` value is the
  base64url of `<mtime>|<ID>`, and the server rebuilds the start key with the
  session's own ClientID. **Bookmarks and open tabs read the whole kind per
  view**, because folder headings and device groups need every row. That read
  is capped at 5,000 bookmark rows and 2,000 tab rows, keeps only the decoded
  fields, and is shown 200 to a page (`?page=N`).
- **Bookmark order is a byte compare of `custom_compressed_v1`**, which
  Chromium builds to sort like the uncompressed position. There is no
  decompression. The top folders are the rows tagged `bookmark_bar`,
  `other_bookmarks` and `synced_bookmarks`, and their children name them by
  Chromium's fixed UUIDs.
- **The index is asked with `begins_with(DataTypeMtime, "<type>#")`.** Each
  row's own `DataType` is checked before it is opened. Only 32904, 963985,
  50119 and 411028 are ever opened, as a Go type with no entry for a bare
  number.
- **With the vault off, an entry that does not open, or the table
  unreachable, a kind page answers 503.** It never shows a partial list that
  looks complete. Some rows cannot be shown: one that does not open, one whose
  browser-encrypted field is set, or one missing its kind's field. Those are
  counted in one line and never printed or logged. At most two viewer reads
  run at once, each within 20 seconds.
- **The pages allow no script.** Every answer carries `Cache-Control:
  no-store`, `Referrer-Policy: no-referrer`, `nosniff`, and a CSP of
  `default-src 'none'` that allows the one style block by its hash. There is
  no form and no image. A URL is a link only for `http` or `https` with a
  host. Times are shown in UTC.
- Identity has no function that seals: `identity/seal.go` only opens. Its
  test vector is go-sync's, so a change to the sealed format changes both in
  one pull request.

## What this rules out

- **Paging bookmarks and tabs 200 index rows at a time.** A folder's
  bookmarks would be split by when they last changed, and a device's tabs
  could land on a page without their header.
- **Creating the key when there is none (`GetOrCreate`).** It breaks what
  `seal-idle` relies on: that an account with a vault entry has had a sync
  that sealed its rows.
- **Asking go-sync for the rows over a new admin route.** That adds a second
  internal contract and a second holder of the key, for a read identity can
  already do.
- **`style-src 'unsafe-inline'`.** It would let a stray `style=` through.
- **Exact counts on the list page.** That would mean four whole-kind reads and
  a key on every visit.
- **A protobuf library.** `identity/go.mod` stays without requirements, and
  `identity/pbwire.go` reads only the fields the pages show.

## What would make this worth revisiting

- go-sync changes the sealed format, the table's attributes or the index.
- A fifth kind is wanted on the web, passwords especially. That is Or's call,
  and it changes `site/privacy.html` in the same pull request.
- Accounts outgrow the caps: many more than 5,000 bookmarks, or a read that
  no longer fits in 20 seconds.
- A passkey-only account appears. Its viewer is #32.
