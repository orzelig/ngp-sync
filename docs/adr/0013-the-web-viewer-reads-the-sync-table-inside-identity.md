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
  is capped at 5,000 bookmark rows and 2,000 tab rows, newest first (so over
  the cap the oldest rows are left out), keeps only the decoded fields, and
  is shown 200 to a page (`?page=N`).
- **What one view keeps is bounded, whatever the rows hold.** go-sync takes
  items up to DynamoDB's 400 KB, so one account could otherwise make one view
  hold about a gigabyte. Each kept string is a copy cut to a cap (1 KB for a
  title, folder or device name, 8 KB for a URL; a cut URL is never a link). A
  folder heading is at most 512 bytes and 64 folders deep. A position is a
  copy of at most 256 bytes. A tab keeps only the navigation it shows, and a
  session header at most 2,000 tab ids. On top of these, each view has a 16 MB
  budget for what it keeps. A view that would go past it answers 503, never a
  partial page. A memory limit on the container is a deploy change, left to
  compose.
- **The history page leaves out what the directives still in the table
  delete.** Chromium does not mark a history row deleted when someone clears
  history. It syncs a history delete directive (data type 150251), which
  go-sync stores and never applies, and the rows stay until they expire after
  14 days. So the history page reads the account's directives (at most 5,000;
  a deleted one is still applied if it still holds its content) and hides
  every visit they cover, with Chromium's meaning
  (`components/history/core/browser/sync/delete_directive_handler.cc` and
  `HistoryBackend::ExpireHistoryForTimes` in `history_backend.cc`). A synced
  history row is one visible visit: its last redirect entry, at the row's one
  visit time (`history_sync_bridge.cc:173`).
  - **Global ID.** Within the directive's range, `start_time_usec` to
    `end_time_usec` with both ends inclusive (`delete_directive_handler.cc:262-265`),
    the viewer takes the final URL of each history row whose visit time is
    one of its `global_id`s. It then hides every history row in that range
    whose final URL is one of those. A `global_id` outside the range hides
    nothing. Those rows can be anywhere in the history, so while a global-ID
    directive is in the table the history page reads the account's history
    once more (at most 10,000 rows, matched by a SHA-256 of the whole URL).
    Over 10,000 it answers 503.
  - **Time range.** Every visit from `start_time_usec` to `end_time_usec`,
    both ends inclusive.
  - **URL.** Visits to the URL at or before `end_time_usec`. The URL is
    matched against every redirect entry of a visit, however many there are
    and however long the URL.
  - **Ignored as Chromium ignores them:** a global-ID directive with no
    `global_id`, or without both `start_time_usec` and `end_time_usec`
    (`delete_directive_handler.cc:243-247`); a time range unless
    `start_time_usec < end_time_usec` (:320-323); a URL directive without
    `end_time_usec` (:368).
  - **`app_id` is not read.** A time-range or URL directive is applied to
    every app's visits, which can only hide more than the devices do.

  A directive is kept whole, with every visit id and its URL uncut, and
  charged to the view's 16 MB budget, so a cut directive never hides less
  than the devices did. Directives are opened only to filter and are never
  shown. One that does not open hides nothing and is counted. Over 5,000
  directives, or past the budget, the page answers 503, never a page that
  might show deleted history.
- **What the history page cannot hide.** Every device processes all its
  stored directives at each start, its own included, and then deletes them.
  Chromium's `DeleteDirectiveHandler` runs them in `MergeDataAndStartSyncing`
  with `DROP_AFTER_PROCESSING` (`delete_directive_handler.cc:481-487`), then
  sends `ACTION_DELETE` (:560-564). A device's own directives are in that
  store too: `syncable_service_based_bridge.cc:167` keeps each local change,
  and :516-540 hands the whole store over at start. A deletion commit carries
  only the type's empty default field (`commit_contribution_impl.cc:308-310`),
  and go-sync's `UpdateSyncEntity` writes `Specifics` from the commit
  unconditionally (`datastore/sync_entity.go`, its update expression), so the
  row keeps only that empty field. So the page matches what the devices show
  only until any of the account's devices restarts, the one that cleared the
  history included. After that the viewer has nothing to match, and the
  history the directive covered shows again until those rows expire, 14 days
  after they were written (`HistoryExpirationIntervalSecs`, which applies to
  history and directive rows). This was read from go-sync's source at
  `GO_SYNC_REF` and Chromium 156's. The viewer cannot close it alone: it needs
  go-sync to apply directives itself (deleting the covered history rows) or
  to keep a deleted directive's content, a change under `gosync/` and Or's to
  decide.
- **Cleared history is disclosed, not patched away (Or, 2026-12-07).** go-sync
  stores Chromium's history delete notes but does not apply them, so cleared
  history stays on the server until it expires, 14 days after it was written;
  the viewer hides what the devices deleted only while the note still exists.
  NGP says so instead of patching go-sync: the history page always shows
  "History you clear in NGP can show here for up to 14 days.", and the
  privacy page has a bullet that the server keeps cleared history for up to
  14 days. A go-sync patch that applies the notes is the way to remove the
  delay later.
- **Once an account's vault entry is marked sealed, a row without the magic
  could not be shown**, as go-sync's own response guard refuses it (ADR 0012).
  Before the mark, such a row is read as it is.
- **The open tabs page shows only the tabs a device's header row lists.** A
  device whose header row is missing, could not be shown or was past the cap
  shows nothing: its tab rows may be closed tabs Chromium keeps for reuse.
- **HEAD reads neither the vault nor the table**, and the list page's counts
  take the account's read slot, like a kind page. Without one, the list page
  shows no counts.
- **Bookmark order is a byte compare of `custom_compressed_v1`**, which
  Chromium builds to sort like the uncompressed position. There is no
  decompression. The top folders are the rows tagged `bookmark_bar`,
  `other_bookmarks` and `synced_bookmarks`, and their children name them by
  Chromium's fixed UUIDs.
- **The index is asked with `begins_with(DataTypeMtime, "<type>#")`.** Each
  row's own `DataType` is checked before it is opened. Only 32904, 963985,
  50119 and 411028 are ever opened for a page, and 150251 only to filter
  history, as a Go type with no entry for a bare number.
- **With the vault off, an entry that does not open, or the table
  unreachable, a kind page answers 503.** It never shows a partial list that
  looks complete. Some rows cannot be shown: one that does not open, one whose
  browser-encrypted field is set, or one missing its kind's field. Those are
  counted in one line and never printed or logged. At most two viewer reads
  run at once, and at most one per account, so one sign-in cannot take both.
  Each read has a 20-second deadline. One DynamoDB call can still run past
  it, up to `dynamoClient`'s own 8-second timeout, because that client takes
  no context.
- **The pages allow no script.** Every answer carries `Cache-Control:
  no-store`, `Referrer-Policy: no-referrer`, `nosniff`, and a CSP of
  `default-src 'none'` that allows the one style block by its hash. There is
  no form and no image. A URL is a link only for `http` or `https` with a
  host. Times are shown in UTC.
- Identity has no function that seals: `identity/seal.go` only opens. Its
  test vector is go-sync's, so a change to the sealed format changes both in
  one pull request.

## Deploy and rollback

- **Identity deploys before the merge.** The pull request changes identity
  and `site/privacy.html` together. `site/` is live on ngp.one about 17
  minutes after a merge to `main`, but identity is live only after Or's
  redeploy. So identity is deployed from the pull request's head first, or
  the privacy page would describe pages that do not exist yet.
- **Rolling the viewer back reverts the privacy line in the same pull
  request.** The Your choices sentence names the viewer. Reverting identity
  without it leaves the privacy page describing pages that are gone.
- Nothing else needs undoing. The viewer writes nothing to the sync table or
  to `vault.json`, and adds no variable, port or proxy rule.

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
- Accounts outgrow the caps: many more than 5,000 bookmarks or history delete
  directives, more than 10,000 history rows while a global-ID directive is in
  the table, a real account that goes past the 16 MB budget, or a read that
  no longer fits in 20 seconds.
- go-sync starts applying history delete directives on the server, or keeps
  a deleted directive's content, or Chromium changes how it deletes synced
  history. Either of the first two closes "What the history page cannot
  hide".
- A passkey-only account appears. Its viewer is #32.
