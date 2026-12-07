package main

// The web viewer's read-only reader of go-sync's table (#31, ADR 0013). It
// asks DynamoDB only Query (on ClientIDDataTypeMtimeIndex) and BatchGetItem;
// go-sync is the table's only writer (ADR 0008). It opens rows of four data
// types only, each a viewKind; there is no function that takes a bare data
// type number. A row whose own DataType is not the page's kind is dropped
// before it is opened. Nothing here logs or returns a title, a URL, a key or
// row bytes: a row that does not open or decode is only counted.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	viewPageSize     = 200  // items to a page
	viewBatchSize    = 100  // keys to a BatchGetItem
	viewBatchRetries = 3    // asks again for UnprocessedKeys
	viewBookmarkCap  = 5000 // bookmark rows read per view
	viewTabsCap      = 2000 // open-tab rows read per view
	viewDirectiveCap = 5000 // history delete directive rows read per history view
	// viewHistoryScanCap is the history rows read, per history view, to find
	// the URLs a global-ID delete directive names; read only while one exists.
	viewHistoryScanCap = 10000
	viewMaxIDLen       = 256
	viewMaxFolderPath  = 64
	viewMaxHeading     = 512 // a folder heading's path, in bytes
	viewIndexName      = "ClientIDDataTypeMtimeIndex"
	windowsEpochDelta  = 11644473600000000 // microseconds from 1601-01-01 to 1970-01-01

	// viewBudgetBytes bounds what one view keeps of the rows it reads
	// (decoded fields, headings, page entries), whatever the rows hold. A
	// view that would keep more answers 503, never a partial page.
	viewBudgetBytes = 16 << 20
	viewEntryCost   = 96 // a kept node, entry or map slot, besides its strings
	// viewDirectiveIDCost is one delete directive's visit id: its slot in the
	// slice it is decoded into and its slot in the map of deleted ids.
	viewDirectiveIDCost = 48
)

// viewKind is one of the four kinds the viewer shows, or kindDirectives.
// Only the five values below exist.
type viewKind struct {
	dataType uint64 // the EntitySpecifics field number, and go-sync's DataType
	path     string // the page under /account/data/
	name     string // the account page's label for it (dynamo.go)
}

var (
	kindBookmarks   = &viewKind{dataType: 32904, path: "bookmarks", name: "Bookmarks"}
	kindHistory     = &viewKind{dataType: 963985, path: "history", name: "History"}
	kindTabs        = &viewKind{dataType: 50119, path: "tabs", name: "Open tabs"}
	kindReadingList = &viewKind{dataType: 411028, path: "reading-list", name: "Reading list"}
	viewKinds       = []*viewKind{kindBookmarks, kindHistory, kindTabs, kindReadingList}

	// kindDirectives is the account's history delete directives. They have
	// no page and are never shown: the history page reads them only to leave
	// out the visits the account's devices deleted (historyDeletes). go-sync
	// stores them and never applies them, and Chromium deletes history by
	// directive, not by marking the history rows deleted.
	kindDirectives = &viewKind{dataType: 150251}
)

func (k *viewKind) prefix() string { return strconv.FormatUint(k.dataType, 10) + "#" }

var (
	errViewTable      = errors.New("the sync table could not be read")
	errViewTimeout    = errors.New("the read ran past its time limit")
	errViewBudget     = errors.New("the read kept more than its budget")
	errViewDirectives = errors.New("more history delete directives than the cap")
	// errViewHistoryScan: more history rows than viewHistoryScanCap to find
	// what a global-ID delete directive names.
	errViewHistoryScan = errors.New("more history rows than the global-ID scan cap")
	errBadAfter        = errors.New("bad after")
)

// viewBudget is what one view may still keep, in bytes (viewBudgetBytes).
type viewBudget struct{ left int }

func newViewBudget(n int) *viewBudget {
	if n <= 0 {
		n = viewBudgetBytes
	}
	return &viewBudget{left: n}
}

// take charges n bytes, and is errViewBudget once the budget is spent.
func (b *viewBudget) take(n int) error {
	b.left -= n
	if b.left < 0 {
		return errViewBudget
	}
	return nil
}

// rowOpener opens one account's rows for one view.
type rowOpener struct {
	clientID string
	key      []byte // nil when the account has no vault entry
	// sealed is the vault entry's mark: every row was sealed, so a row
	// without the magic is not read as it is (ADR 0012, as go-sync's own
	// response guard).
	sealed bool
}

// syncReader reads go-sync's table through identity's DynamoDB client.
type syncReader struct {
	d *dynamoClient
	// budget is what one view may keep, in bytes; 0 is viewBudgetBytes.
	budget int
}

// rowKey is a row's place in the index: its ID and the mtime in DataTypeMtime.
type rowKey struct {
	ID    string
	Mtime string // digits
}

// syncRow is a fetched row, with only the attributes the viewer reads. Name
// and NonUniqueName are never asked for.
type syncRow struct {
	ID         string
	ParentID   string
	DataType   uint64
	Mtime      int64
	Specifics  []byte
	Deleted    bool
	Folder     bool
	ServerTag  string
	Expiration int64 // unix seconds; 0 when not set
}

// --- After tokens: history and reading list pages ---------------------------

// encodeAfter is the ?after= value for a page that starts after k.
func encodeAfter(k rowKey) string {
	return base64.RawURLEncoding.EncodeToString([]byte(k.Mtime + "|" + k.ID))
}

// decodeAfter parses an ?after= value. It carries no ClientID and no data
// type: the start key is rebuilt from the session's own ClientID and the
// page's kind.
func decodeAfter(s string) (rowKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return rowKey{}, errBadAfter
	}
	mt, id, ok := strings.Cut(string(b), "|")
	if !ok || len(mt) < 1 || len(mt) > 19 || id == "" || len(id) > viewMaxIDLen {
		return rowKey{}, errBadAfter
	}
	for _, c := range mt {
		if c < '0' || c > '9' {
			return rowKey{}, errBadAfter
		}
	}
	return rowKey{ID: id, Mtime: mt}, nil
}

// --- DynamoDB ---------------------------------------------------------------

func attrS(s string) map[string]string { return map[string]string{"S": s} }

func (r *syncReader) call(ctx context.Context, target string, body map[string]any) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, errViewTimeout
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	raw, err := r.d.call("DynamoDB_20120810."+target, payload)
	if err != nil {
		return nil, errViewTable
	}
	if ctx.Err() != nil {
		return nil, errViewTimeout
	}
	return raw, nil
}

// queryKeys asks the index for up to limit keys of kind k in clientID's
// partition, after start when it is not nil. next is the last key read when
// DynamoDB says there may be more.
func (r *syncReader) queryKeys(ctx context.Context, clientID string, k *viewKind, limit int, start *rowKey, newestFirst bool) (keys []rowKey, next *rowKey, err error) {
	body := map[string]any{
		"TableName":              r.d.table,
		"IndexName":              viewIndexName,
		"KeyConditionExpression": "#c = :c AND begins_with(#dtm, :p)",
		"ProjectionExpression":   "#id, #dtm",
		"ExpressionAttributeNames": map[string]string{
			"#c": "ClientID", "#dtm": "DataTypeMtime", "#id": "ID",
		},
		"ExpressionAttributeValues": map[string]any{
			":c": attrS(clientID),
			":p": attrS(k.prefix()),
		},
		"Limit":            limit,
		"ScanIndexForward": !newestFirst,
	}
	if start != nil {
		body["ExclusiveStartKey"] = map[string]any{
			"ClientID":      attrS(clientID),
			"ID":            attrS(start.ID),
			"DataTypeMtime": attrS(k.prefix() + start.Mtime),
		}
	}
	raw, err := r.call(ctx, "Query", body)
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		Items            []map[string]json.RawMessage `json:"Items"`
		LastEvaluatedKey map[string]json.RawMessage   `json:"LastEvaluatedKey"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, errViewTable
	}
	for _, it := range out.Items {
		if key, ok := indexKey(it, k); ok {
			keys = append(keys, key)
		}
	}
	if len(out.LastEvaluatedKey) > 0 {
		key, ok := indexKey(out.LastEvaluatedKey, k)
		if !ok {
			return nil, nil, errViewTable
		}
		next = &key
	}
	return keys, next, nil
}

func indexKey(it map[string]json.RawMessage, k *viewKind) (rowKey, bool) {
	id, _ := avString(it["ID"])
	dtm, _ := avString(it["DataTypeMtime"])
	mt, ok := strings.CutPrefix(dtm, k.prefix())
	if !ok || id == "" {
		return rowKey{}, false
	}
	return rowKey{ID: id, Mtime: mt}, true
}

// allKeys reads every key of kind k, up to limit, most recently changed
// first, so over the cap it is the oldest rows that are left out. over is
// true when there are more.
func (r *syncReader) allKeys(ctx context.Context, clientID string, k *viewKind, limit int) (keys []rowKey, over bool, err error) {
	var start *rowKey
	for {
		got, next, err := r.queryKeys(ctx, clientID, k, limit+1-len(keys), start, true)
		if err != nil {
			return nil, false, err
		}
		keys = append(keys, got...)
		if len(keys) > limit {
			return keys[:limit], true, nil
		}
		if next == nil {
			return keys, false, nil
		}
		start = next
	}
}

// getRows fetches the rows with these IDs in clientID's partition, in the
// order given, with BatchGetItem, viewBatchSize keys at a time. A key still
// unprocessed after viewBatchRetries is an error: a page never looks
// complete when it is not.
func (r *syncReader) getRows(ctx context.Context, clientID string, ids []string) ([]syncRow, error) {
	byID := make(map[string]syncRow, len(ids))
	for i := 0; i < len(ids); i += viewBatchSize {
		batch := ids[i:min(i+viewBatchSize, len(ids))]
		keys := make([]any, 0, len(batch))
		for _, id := range batch {
			keys = append(keys, map[string]any{"ClientID": attrS(clientID), "ID": attrS(id)})
		}
		for try := 0; len(keys) > 0; try++ {
			if try > viewBatchRetries {
				return nil, errViewTable
			}
			if try > 0 {
				t := time.NewTimer(time.Duration(try) * 50 * time.Millisecond)
				select {
				case <-t.C:
				case <-ctx.Done():
					t.Stop()
					return nil, errViewTimeout
				}
			}
			body := map[string]any{"RequestItems": map[string]any{r.d.table: map[string]any{
				"Keys":                 keys,
				"ProjectionExpression": "#id, #pid, #dt, #mt, #sp, #del, #f, #tag, #exp",
				"ExpressionAttributeNames": map[string]string{
					"#id": "ID", "#pid": "ParentID", "#dt": "DataType", "#mt": "Mtime",
					"#sp": "Specifics", "#del": "Deleted", "#f": "Folder",
					"#tag": "ServerDefinedUniqueTag", "#exp": "ExpirationTime",
				},
			}}}
			raw, err := r.call(ctx, "BatchGetItem", body)
			if err != nil {
				return nil, err
			}
			var out struct {
				Responses       map[string][]map[string]json.RawMessage `json:"Responses"`
				UnprocessedKeys map[string]struct {
					Keys []any `json:"Keys"`
				} `json:"UnprocessedKeys"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				return nil, errViewTable
			}
			for _, it := range out.Responses[r.d.table] {
				row, ok := parseRow(it)
				if ok {
					byID[row.ID] = row
				}
			}
			keys = out.UnprocessedKeys[r.d.table].Keys
		}
	}
	rows := make([]syncRow, 0, len(ids))
	for _, id := range ids {
		if row, ok := byID[id]; ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func avString(raw json.RawMessage) (string, bool) {
	var v struct{ S *string }
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || v.S == nil {
		return "", false
	}
	return *v.S, true
}

func avNumber(raw json.RawMessage) (int64, bool) {
	var v struct{ N *string }
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || v.N == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(*v.N, 10, 64)
	return n, err == nil
}

func avBool(raw json.RawMessage) bool {
	var v struct{ BOOL bool }
	return len(raw) > 0 && json.Unmarshal(raw, &v) == nil && v.BOOL
}

func avBytes(raw json.RawMessage) []byte {
	var v struct{ B []byte } // encoding/json reads base64 into []byte
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v.B
}

func parseRow(it map[string]json.RawMessage) (syncRow, bool) {
	id, ok := avString(it["ID"])
	if !ok {
		return syncRow{}, false
	}
	dt, _ := avNumber(it["DataType"])
	mt, _ := avNumber(it["Mtime"])
	exp, _ := avNumber(it["ExpirationTime"])
	pid, _ := avString(it["ParentID"])
	tag, _ := avString(it["ServerDefinedUniqueTag"])
	row := syncRow{
		ID: id, ParentID: pid, Mtime: mt, Specifics: avBytes(it["Specifics"]),
		Deleted: avBool(it["Deleted"]), Folder: avBool(it["Folder"]),
		ServerTag: tag, Expiration: exp,
	}
	if dt > 0 {
		row.DataType = uint64(dt)
	}
	return row, true
}

// --- Opening a row ----------------------------------------------------------

// rowShown is whether a fetched row belongs on the page at all: its own
// DataType is the kind's, it is not deleted, and it has not expired
// (go-sync's own rule for history). Rows that are not shown are neither
// opened nor counted.
func rowShown(row syncRow, k *viewKind, now time.Time) bool {
	if row.DataType != k.dataType || row.Deleted {
		return false
	}
	return row.Expiration == 0 || row.Expiration > now.Unix()
}

// kindSpecifics opens a row of kind k and returns its kind's message. ok is
// false when it could not be shown: sealed with no key or not opening, not
// sealed in an account whose entry is marked sealed, the browser's own
// `encrypted` field set, its kind's field missing, or bytes that do not
// parse.
func kindSpecifics(op rowOpener, k *viewKind, row syncRow) ([]byte, bool) {
	spec := row.Specifics
	if isSealed(spec) {
		if op.key == nil {
			return nil, false
		}
		o, err := openSealed(op.key, op.clientID, row.ID, spec)
		if err != nil {
			return nil, false
		}
		spec = o.Specifics
	} else if op.sealed {
		return nil, false
	}
	inner, found, encrypted, err := entitySpecifics(spec, k.dataType)
	if err != nil || encrypted || !found {
		return nil, false
	}
	return inner, true
}

// --- What the pages show ----------------------------------------------------

// viewItem is one line on a kind page.
type viewItem struct {
	Text string // the title, or the URL when there is no title
	URL  string
	Link bool // URL is http or https with a host (safeLink), and was not cut
	Meta string
}

// viewGroup is a heading and its items on one page.
type viewGroup struct {
	Heading string
	Items   []viewItem
}

// kindPage is one page of a kind.
type kindPage struct {
	Groups    []viewGroup
	Hidden    int    // "N items could not be shown"
	Next      string // the next page's query string, without "?"
	Prev      string
	Truncated bool // the kind had more rows than its cap
	Empty     bool // the kind has nothing to show
}

var errNoSuchPage = errors.New("no such page")

func newItem(title, url, meta string) viewItem {
	text := title
	if text == "" {
		text = url
	}
	return viewItem{Text: text, URL: url, Link: safeLink(url) && !textCut(url, viewMaxURL), Meta: meta}
}

// itemCost is what keeping one item costs the budget.
func itemCost(title, url string) int { return viewEntryCost + len(title) + len(url) }

// groupedEntry is an item with its group, before paging.
type groupedEntry struct {
	group   int // groups with one heading text stay apart
	heading string
	item    viewItem
}

// pageGroups is page n (1-based) of entries, viewPageSize to a page, with a
// heading before the first item of each group on the page. A page past the
// end is errNoSuchPage; page 1 of nothing is an empty page.
func pageGroups(entries []groupedEntry, n int) ([]viewGroup, bool, error) {
	if n < 1 || (n > 1 && (n-1)*viewPageSize >= len(entries)) {
		return nil, false, errNoSuchPage
	}
	lo := (n - 1) * viewPageSize
	hi := min(lo+viewPageSize, len(entries))
	var out []viewGroup
	last := -1
	for _, e := range entries[lo:hi] {
		if e.group != last || len(out) == 0 {
			out = append(out, viewGroup{Heading: e.heading})
			last = e.group
		}
		out[len(out)-1].Items = append(out[len(out)-1].Items, e.item)
	}
	return out, hi < len(entries), nil
}

func pageQuery(n int) string { return "page=" + strconv.Itoa(n) }

// --- History and reading list: one index page per view ----------------------

// indexPage reads one page of kind k, most recently changed first, and
// returns its rows that are shown and the next page's ?after= value.
func (r *syncReader) indexPage(ctx context.Context, clientID string, k *viewKind, after *rowKey, now time.Time) ([]syncRow, string, error) {
	keys, next, err := r.queryKeys(ctx, clientID, k, viewPageSize, after, true)
	if err != nil {
		return nil, "", err
	}
	ids := make([]string, len(keys))
	for i, key := range keys {
		ids[i] = key.ID
	}
	rows, err := r.getRows(ctx, clientID, ids)
	if err != nil {
		return nil, "", err
	}
	shown := rows[:0]
	for _, row := range rows {
		if rowShown(row, k, now) {
			shown = append(shown, row)
		}
	}
	nextAfter := ""
	if next != nil {
		nextAfter = "after=" + encodeAfter(*next)
	}
	return shown, nextAfter, nil
}

// historyTime is a visit time as the page shows it, in UTC.
func historyTime(windowsMicros int64) string {
	if windowsMicros <= windowsEpochDelta {
		return ""
	}
	return time.UnixMicro(windowsMicros - windowsEpochDelta).UTC().Format("Jan 2, 2006, 15:04 UTC")
}

// historyDeletes is what the account's history delete directives deleted,
// with Chromium's meaning (components/history/core/browser/sync/
// delete_directive_handler.cc, and HistoryBackend::ExpireHistoryForTimes in
// history_backend.cc). A synced history row is one visible visit: its last
// redirect entry, at the row's one visit time.
//
//   - A global-ID directive, within its range [start, end] (both ends
//     inclusive), takes the URL of each visit whose time is one of its
//     global_ids, then deletes every visit in the range to any of those URLs.
//     A global_id outside the range finds nothing.
//   - A time-range directive deletes every visit in [start, end].
//   - A URL directive deletes the visits to its URL, any redirect entry's,
//     at or before its end time.
//
// A directive Chromium would ignore is ignored (add). app_id is not read:
// applying a directive to every app only hides more.
type historyDeletes struct {
	gids   []*gidDelete
	byID   map[int64][]*gidDelete // each global_id, to the directives naming it
	ranges [][2]int64             // Unix microseconds, inclusive
	// urls is each URL directive's whole URL and the latest end time of the
	// directives naming it (Unix microseconds, inclusive).
	urls map[string]int64
	// hidden counts the directives that could not be opened: they hide
	// nothing and are counted on the history page.
	hidden int
}

// gidDelete is one global-ID directive: its range, and once the account's
// history has been read (resolveGlobalIDs), the URLs of the visits its
// global_ids name, as SHA-256 of the whole URL.
type gidDelete struct {
	start, end int64 // Unix microseconds, inclusive
	urls       map[[32]byte]bool
}

func newHistoryDeletes() *historyDeletes {
	return &historyDeletes{byID: map[int64][]*gidDelete{}, urls: map[string]int64{}}
}

// add takes one directive, as Chromium's DeleteDirectiveHandler checks it: a
// global-ID directive needs a global_id and both ends
// (delete_directive_handler.cc:243-247), a time range needs start < end
// (:320-323), and a URL directive needs its end time (:368). It reports what
// it kept, for the view's budget: 0 when it accepted nothing, so a directive
// Chromium ignores costs nothing and is dropped at once.
func (d *historyDeletes) add(dd deleteDirective) (kept int) {
	if len(dd.GlobalIDs) > 0 && dd.GIDHasRange {
		g := &gidDelete{start: dd.GIDStart, end: dd.GIDEnd, urls: map[[32]byte]bool{}}
		d.gids = append(d.gids, g)
		for _, id := range dd.GlobalIDs {
			if l := d.byID[id]; len(l) == 0 || l[len(l)-1] != g {
				d.byID[id] = append(l, g)
			}
		}
		kept += viewEntryCost + viewDirectiveIDCost*len(dd.GlobalIDs)
	}
	if dd.HasRange && dd.RangeStart < dd.RangeEnd {
		d.ranges = append(d.ranges, [2]int64{dd.RangeStart, dd.RangeEnd})
		kept += viewEntryCost
	}
	if dd.HasURL && dd.URL != "" && dd.URLHasEnd {
		if cur, ok := d.urls[dd.URL]; !ok || dd.URLEnd > cur {
			d.urls[dd.URL] = dd.URLEnd
		}
		kept += viewEntryCost + 2*len(dd.URL)
	}
	return kept
}

// visit is ExpireHistoryForTimes' first pass for one history row: a row whose
// visit time is one of a global-ID directive's ids, inside that directive's
// range, gives the directive its final URL. It reports how many URLs it added.
func (d *historyDeletes) visit(h historyFields) int {
	added := 0
	unix := h.VisitTime - windowsEpochDelta
	for _, g := range d.byID[h.VisitTime] {
		if unix >= g.start && unix <= g.end && !g.urls[h.FinalURL] {
			g.urls[h.FinalURL] = true
			added++
		}
	}
	return added
}

// urlEnd is what decodeHistory asks of each redirect entry's url: the latest
// end time of the URL directives naming it. The lookup does not copy url.
func (d *historyDeletes) urlEnd(url []byte) (int64, bool) {
	end, ok := d.urls[string(url)]
	return end, ok
}

// covers reports whether a history row was deleted by a directive.
func (d *historyDeletes) covers(h historyFields) bool {
	unix := h.VisitTime - windowsEpochDelta
	for _, g := range d.gids {
		if unix >= g.start && unix <= g.end && g.urls[h.FinalURL] {
			return true
		}
	}
	for _, r := range d.ranges {
		if unix >= r[0] && unix <= r[1] {
			return true
		}
	}
	// URL directives were matched against every redirect entry while the row
	// was decoded (decodeHistory with urlEnd).
	return h.URLDeleted && unix <= h.URLDeletedUntil
}

// readDeletes reads every history delete directive of the account. A
// directive marked deleted is read too, but once a device has processed and
// deleted it, go-sync holds only the type's empty field for it, so it hides
// nothing and the history it covered shows again (ADR 0013, "What the
// history page cannot hide"). One that is deleted and does not decode is
// dropped uncounted; one that is not deleted and does not open is counted.
// More directives than viewDirectiveCap is an error: a page that might show
// deleted history is not shown. With a global-ID directive among them, the
// account's history is read once more to find the URLs it names
// (resolveGlobalIDs).
func (r *syncReader) readDeletes(ctx context.Context, op rowOpener, budget *viewBudget) (*historyDeletes, error) {
	d := newHistoryDeletes()
	keep := func(row syncRow) bool { return row.DataType == kindDirectives.dataType }
	over, err := r.eachRow(ctx, op.clientID, kindDirectives, viewDirectiveCap, keep, func(row syncRow) error {
		inner, ok := kindSpecifics(op, kindDirectives, row)
		var dd deleteDirective
		if ok {
			var err error
			dd, err = decodeDeleteDirective(inner)
			ok = err == nil
		}
		if !ok {
			if !row.Deleted {
				d.hidden++
			}
			return nil
		}
		// A directive is kept whole, never cut. Only what add accepted is
		// charged: one Chromium ignores costs nothing. Past the budget the
		// page is the 503 page, so memory stays within the budget plus one row.
		if kept := d.add(dd); kept > 0 {
			return budget.take(kept)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if over {
		return nil, errViewDirectives
	}
	if err := r.resolveGlobalIDs(ctx, op, d, budget); err != nil {
		return nil, err
	}
	return d, nil
}

// resolveGlobalIDs is ExpireHistoryForTimes' first pass, over the account's
// whole history: the visits a global-ID directive names may be on any page,
// and the visits it then deletes on another. It reads only when there is a
// global-ID directive. More history rows than viewHistoryScanCap is an
// error, so the 503 page: a page that might show deleted history is not
// shown. A row that does not open or decode names nothing here; it is
// counted on its own page.
func (r *syncReader) resolveGlobalIDs(ctx context.Context, op rowOpener, d *historyDeletes, budget *viewBudget) error {
	if len(d.gids) == 0 {
		return nil
	}
	keep := func(row syncRow) bool { return row.DataType == kindHistory.dataType && !row.Deleted }
	over, err := r.eachRow(ctx, op.clientID, kindHistory, viewHistoryScanCap, keep, func(row syncRow) error {
		inner, ok := kindSpecifics(op, kindHistory, row)
		if !ok {
			return nil
		}
		h, ok := decodeHistoryOK(inner, nil)
		if !ok || !h.HasEntry {
			return nil
		}
		return budget.take(viewEntryCost * d.visit(h))
	})
	if err != nil {
		return err
	}
	if over {
		return errViewHistoryScan
	}
	return nil
}

func (r *syncReader) readHistory(ctx context.Context, op rowOpener, after *rowKey, now time.Time, budget *viewBudget) (kindPage, error) {
	deletes, err := r.readDeletes(ctx, op, budget)
	if err != nil {
		return kindPage{}, err
	}
	rows, next, err := r.indexPage(ctx, op.clientID, kindHistory, after, now)
	if err != nil {
		return kindPage{}, err
	}
	type visit struct {
		at   int64
		item viewItem
	}
	var visits []visit
	page := kindPage{Hidden: deletes.hidden}
	for _, row := range rows {
		inner, ok := kindSpecifics(op, kindHistory, row)
		var h historyFields
		if ok {
			h, ok = decodeHistoryOK(inner, deletes.urlEnd)
		}
		if !ok || !h.HasEntry {
			page.Hidden++
			continue
		}
		if deletes.covers(h) {
			continue // deleted on a device: not shown and not counted
		}
		if err := budget.take(itemCost(h.Title, h.URL)); err != nil {
			return kindPage{}, err
		}
		visits = append(visits, visit{h.VisitTime, newItem(h.Title, h.URL, historyTime(h.VisitTime))})
	}
	sort.SliceStable(visits, func(i, j int) bool { return visits[i].at > visits[j].at })
	if len(visits) > 0 {
		g := viewGroup{}
		for _, v := range visits {
			g.Items = append(g.Items, v.item)
		}
		page.Groups = []viewGroup{g}
	}
	page.Next = next
	page.Empty = after == nil && len(visits) == 0 && page.Hidden == 0 && next == ""
	return page, nil
}

func decodeHistoryOK(b []byte, urlEnd func([]byte) (int64, bool)) (historyFields, bool) {
	h, err := decodeHistory(b, urlEnd)
	return h, err == nil
}

func (r *syncReader) readReadingList(ctx context.Context, op rowOpener, after *rowKey, now time.Time, budget *viewBudget) (kindPage, error) {
	rows, next, err := r.indexPage(ctx, op.clientID, kindReadingList, after, now)
	if err != nil {
		return kindPage{}, err
	}
	var page kindPage
	g := viewGroup{}
	for _, row := range rows {
		inner, ok := kindSpecifics(op, kindReadingList, row)
		if !ok {
			page.Hidden++
			continue
		}
		e, err := decodeReadingList(inner)
		if err != nil {
			page.Hidden++
			continue
		}
		status := "Unread"
		if e.Status == readingListRead {
			status = "Read"
		}
		if err := budget.take(itemCost(e.Title, e.URL)); err != nil {
			return kindPage{}, err
		}
		g.Items = append(g.Items, newItem(e.Title, e.URL, status))
	}
	if len(g.Items) > 0 {
		page.Groups = []viewGroup{g}
	}
	page.Next = next
	page.Empty = after == nil && len(rows) == 0 && next == ""
	return page, nil
}

// --- Bookmarks and open tabs: the whole kind per view -----------------------

// eachRow reads every row of kind k, up to limit, most recently changed
// first, in batches: fn sees each row keep accepts, and the batch's bytes are
// dropped before the next one is fetched. An error from fn ends the read.
func (r *syncReader) eachRow(ctx context.Context, clientID string, k *viewKind, limit int, keep func(syncRow) bool, fn func(syncRow) error) (over bool, err error) {
	keys, over, err := r.allKeys(ctx, clientID, k, limit)
	if err != nil {
		return false, err
	}
	if over && (k == kindDirectives || k == kindHistory) {
		return true, nil // the history page is not shown at all: read no row
	}
	for i := 0; i < len(keys); i += viewBatchSize {
		batch := keys[i:min(i+viewBatchSize, len(keys))]
		ids := make([]string, len(batch))
		for j, key := range batch {
			ids[j] = key.ID
		}
		rows, err := r.getRows(ctx, clientID, ids)
		if err != nil {
			return false, err
		}
		for _, row := range rows {
			if keep(row) {
				if err := fn(row); err != nil {
					return false, err
				}
			}
		}
	}
	return over, nil
}

// shownRows is eachRow's keep for a kind page: rowShown.
func shownRows(k *viewKind, now time.Time) func(syncRow) bool {
	return func(row syncRow) bool { return rowShown(row, k, now) }
}

// Chromium's permanent bookmark folders: the server tag of each top folder's
// row, and the fixed UUID its children name it by
// (components/bookmarks/browser/bookmark_uuids.cc), in the order shown.
var topFolders = []struct{ tag, uuid, name string }{
	{"bookmark_bar", "0bc5d13f-2cba-5d74-951f-3f233fe6c908", "Bookmarks bar"},
	{"other_bookmarks", "82b081ec-3dd3-529c-8475-ab6c344590dd", "Other bookmarks"},
	{"synced_bookmarks", "4cf2e351-0e85-532b-bb37-df045d8f8d0f", "Mobile bookmarks"},
}

const (
	folderNotFound = "Folder not found"
	unnamedFolder  = "Unnamed folder"
	unnamedDevice  = "Unnamed device"
)

type bookmarkNode struct {
	id, parentID string // the row's ID and ParentID
	guid, parent string // guid and parent_guid
	title, url   string
	position     []byte
	folder       bool
	top          int // index in topFolders, or -1
	children     []*bookmarkNode
}

func lessPosition(a, b *bookmarkNode) bool {
	switch {
	case a.position == nil && b.position == nil:
		return a.id < b.id
	case a.position == nil:
		return false
	case b.position == nil:
		return true
	}
	if c := bytes.Compare(a.position, b.position); c != 0 {
		return c < 0
	}
	return a.id < b.id
}

// subHeading is a sub-folder's heading: its parent's, " / ", and its name,
// cut to viewMaxHeading bytes.
func subHeading(path, name string) string {
	if name == "" {
		name = unnamedFolder
	}
	h := path + " / " + name
	if len(h) > viewMaxHeading {
		return keepText([]byte(h), viewMaxHeading)
	}
	return h
}

func (r *syncReader) readBookmarks(ctx context.Context, op rowOpener, pageN int, now time.Time, budget *viewBudget) (kindPage, error) {
	var page kindPage
	var nodes []*bookmarkNode
	over, err := r.eachRow(ctx, op.clientID, kindBookmarks, viewBookmarkCap, shownRows(kindBookmarks, now), func(row syncRow) error {
		inner, ok := kindSpecifics(op, kindBookmarks, row)
		if !ok {
			page.Hidden++
			return nil
		}
		b, err := decodeBookmark(inner)
		if err != nil {
			page.Hidden++
			return nil
		}
		n := &bookmarkNode{
			id: row.ID, parentID: row.ParentID, guid: b.GUID, parent: b.ParentGUID,
			title: b.title(), url: b.URL, position: b.Position, top: -1,
			folder: (b.HasType && b.Type == bookmarkTypeFolder) || (!b.HasType && row.Folder),
		}
		for i, t := range topFolders {
			if row.ServerTag == t.tag {
				n.top, n.folder = i, true
			}
		}
		if row.ServerTag != "" && n.top < 0 {
			return nil // the root (google_chrome_bookmarks) and other permanent rows are not shown
		}
		// The node, and its id and guid again as map keys.
		if err := budget.take(viewEntryCost + 2*len(n.id) + len(n.parentID) + 2*len(n.guid) + len(n.parent) +
			len(n.title) + len(n.url) + len(n.position)); err != nil {
			return err
		}
		nodes = append(nodes, n)
		return nil
	})
	if err != nil {
		return kindPage{}, err
	}
	page.Truncated = over

	// Folders by every name a child may use for them.
	tops := make([]*bookmarkNode, len(topFolders))
	byName := map[string]*bookmarkNode{}
	for i, t := range topFolders {
		tops[i] = &bookmarkNode{top: i, folder: true, title: t.name, id: t.tag}
		byName["g:"+t.uuid] = tops[i]
	}
	for _, n := range nodes {
		if n.top >= 0 {
			if n.guid != "" {
				byName["g:"+n.guid] = tops[n.top]
			}
			byName["i:"+n.id] = tops[n.top]
		} else if n.folder {
			if n.guid != "" {
				byName["g:"+n.guid] = n
			}
			byName["i:"+n.id] = n
		}
	}
	parentOf := func(n *bookmarkNode) *bookmarkNode {
		if n.parent != "" {
			return byName["g:"+n.parent]
		}
		if n.parentID != "" {
			return byName["i:"+n.parentID]
		}
		return nil
	}
	for _, n := range nodes {
		if n.top >= 0 {
			continue
		}
		if p := parentOf(n); p != nil && p != n {
			p.children = append(p.children, n)
		}
	}

	var entries []groupedEntry
	reached := map[*bookmarkNode]bool{}
	group := 0
	var walk func(f *bookmarkNode, path string, depth int) error
	walk = func(f *bookmarkNode, path string, depth int) error {
		if reached[f] || depth > viewMaxFolderPath {
			return nil
		}
		reached[f] = true
		var marks, folders []*bookmarkNode
		for _, c := range f.children {
			if c.folder {
				folders = append(folders, c)
			} else {
				marks = append(marks, c)
			}
		}
		sort.SliceStable(marks, func(i, j int) bool { return lessPosition(marks[i], marks[j]) })
		sort.SliceStable(folders, func(i, j int) bool { return lessPosition(folders[i], folders[j]) })
		if len(marks) > 0 {
			group++
			// The heading is one string, shared by the folder's entries.
			if err := budget.take(len(path) + viewEntryCost*len(marks)); err != nil {
				return err
			}
			for _, m := range marks {
				reached[m] = true
				entries = append(entries, groupedEntry{group, path, newItem(m.title, m.url, "")})
			}
		}
		for _, sub := range folders {
			if err := walk(sub, subHeading(path, sub.title), depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, t := range tops {
		if err := walk(t, t.title, 0); err != nil {
			return kindPage{}, err
		}
	}
	var lost []*bookmarkNode
	for _, n := range nodes {
		if !n.folder && !reached[n] {
			lost = append(lost, n)
		}
	}
	sort.SliceStable(lost, func(i, j int) bool { return lessPosition(lost[i], lost[j]) })
	group++
	if err := budget.take(viewEntryCost * len(lost)); err != nil {
		return kindPage{}, err
	}
	for _, m := range lost {
		entries = append(entries, groupedEntry{group, folderNotFound, newItem(m.title, m.url, "")})
	}

	groups, more, err := pageGroups(entries, pageN)
	if err != nil {
		return kindPage{}, err
	}
	page.Groups, page.Empty = groups, len(entries) == 0
	if more {
		page.Next = pageQuery(pageN + 1)
	}
	if pageN > 1 {
		page.Prev = pageQuery(pageN - 1)
	}
	return page, nil
}

type sessionGroup struct {
	name      string
	hasHeader bool
	order     []int32 // the header's windows' tabs, in order
	mtime     int64   // the header row's Mtime
	tabs      map[int32]sessionTab
}

// readTabs shows each device's open tabs: the tabs its header row lists, in
// that order. A tab row the header does not list is a closed tab, and a
// device whose header row is missing, could not be shown or was past the cap
// shows nothing: its tab rows may be closed tabs Chromium keeps for reuse.
func (r *syncReader) readTabs(ctx context.Context, op rowOpener, pageN int, now time.Time, budget *viewBudget) (kindPage, error) {
	var page kindPage
	sessions := map[string]*sessionGroup{}
	over, err := r.eachRow(ctx, op.clientID, kindTabs, viewTabsCap, shownRows(kindTabs, now), func(row syncRow) error {
		inner, ok := kindSpecifics(op, kindTabs, row)
		if !ok {
			page.Hidden++
			return nil
		}
		s, err := decodeSession(inner)
		if err != nil {
			page.Hidden++
			return nil
		}
		g := sessions[s.Tag]
		if g == nil {
			if err := budget.take(viewEntryCost + 2*len(s.Tag)); err != nil {
				return err
			}
			g = &sessionGroup{tabs: map[int32]sessionTab{}}
			sessions[s.Tag] = g
		}
		// Rows come newest first: the first header and the first row of a
		// tab id are the ones kept.
		if s.HasHeader && !g.hasHeader {
			if err := budget.take(viewEntryCost + len(s.Header.ClientName) + 4*len(s.Header.Tabs)); err != nil {
				return err
			}
			g.hasHeader, g.name, g.order, g.mtime = true, s.Header.ClientName, s.Header.Tabs, row.Mtime
		}
		if _, seen := g.tabs[s.Tab.TabID]; s.HasTab && !seen {
			if err := budget.take(itemCost(s.Tab.Nav.Title, s.Tab.Nav.URL)); err != nil {
				return err
			}
			g.tabs[s.Tab.TabID] = s.Tab
		}
		return nil
	})
	if err != nil {
		return kindPage{}, err
	}
	page.Truncated = over

	tags := make([]string, 0, len(sessions))
	for tag, g := range sessions {
		if g.hasHeader {
			tags = append(tags, tag)
		}
	}
	sort.Slice(tags, func(i, j int) bool {
		a, b := sessions[tags[i]], sessions[tags[j]]
		if a.mtime != b.mtime {
			return a.mtime > b.mtime
		}
		return tags[i] < tags[j]
	})
	var entries []groupedEntry
	for gi, tag := range tags {
		g := sessions[tag]
		name := g.name
		if name == "" {
			name = unnamedDevice
		}
		for _, id := range g.order {
			t, ok := g.tabs[id]
			if !ok {
				continue
			}
			if nav, ok := t.current(); ok {
				if err := budget.take(viewEntryCost); err != nil {
					return kindPage{}, err
				}
				entries = append(entries, groupedEntry{gi, name, newItem(nav.Title, nav.URL, "")})
			}
		}
	}
	groups, more, err := pageGroups(entries, pageN)
	if err != nil {
		return kindPage{}, err
	}
	page.Groups, page.Empty = groups, len(entries) == 0
	if more {
		page.Next = pageQuery(pageN + 1)
	}
	if pageN > 1 {
		page.Prev = pageQuery(pageN - 1)
	}
	return page, nil
}

// readKind reads one page of kind k. after is the history and reading list's
// start; pageN the bookmarks and tabs' page. Each call has its own budget.
func (r *syncReader) readKind(ctx context.Context, k *viewKind, op rowOpener, after *rowKey, pageN int, now time.Time) (kindPage, error) {
	budget := newViewBudget(r.budget)
	switch k {
	case kindBookmarks:
		return r.readBookmarks(ctx, op, pageN, now, budget)
	case kindTabs:
		return r.readTabs(ctx, op, pageN, now, budget)
	case kindHistory:
		return r.readHistory(ctx, op, after, now, budget)
	case kindReadingList:
		return r.readReadingList(ctx, op, after, now, budget)
	}
	return kindPage{}, fmt.Errorf("no such kind")
}
