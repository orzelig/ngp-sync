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
	viewPageSize      = 200  // items to a page
	viewBatchSize     = 100  // keys to a BatchGetItem
	viewBatchRetries  = 3    // asks again for UnprocessedKeys
	viewBookmarkCap   = 5000 // bookmark rows read per view
	viewTabsCap       = 2000 // open-tab rows read per view
	viewMaxIDLen      = 256
	viewMaxFolderPath = 64
	viewIndexName     = "ClientIDDataTypeMtimeIndex"
	windowsEpochDelta = 11644473600000000 // microseconds from 1601-01-01 to 1970-01-01
)

// viewKind is one of the four kinds the viewer shows. Only the four values
// below exist.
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
)

func (k *viewKind) prefix() string { return strconv.FormatUint(k.dataType, 10) + "#" }

var (
	errViewTable   = errors.New("the sync table could not be read")
	errViewTimeout = errors.New("the read ran past its time limit")
	errBadAfter    = errors.New("bad after")
)

// syncReader reads go-sync's table through identity's DynamoDB client.
type syncReader struct {
	d *dynamoClient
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

// allKeys reads every key of kind k, up to limit. over is true when there
// are more.
func (r *syncReader) allKeys(ctx context.Context, clientID string, k *viewKind, limit int) (keys []rowKey, over bool, err error) {
	var start *rowKey
	for {
		got, next, err := r.queryKeys(ctx, clientID, k, limit+1-len(keys), start, false)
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
// false when it could not be shown: sealed with no key or not opening, the
// browser's own `encrypted` field set, its kind's field missing, or bytes
// that do not parse.
func kindSpecifics(key []byte, clientID string, k *viewKind, row syncRow) ([]byte, bool) {
	spec := row.Specifics
	if isSealed(spec) {
		if key == nil {
			return nil, false
		}
		o, err := openSealed(key, clientID, row.ID, spec)
		if err != nil {
			return nil, false
		}
		spec = o.Specifics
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
	Link bool // URL is http or https with a host (safeLink)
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
	return viewItem{Text: text, URL: url, Link: safeLink(url), Meta: meta}
}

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

func (r *syncReader) readHistory(ctx context.Context, key []byte, clientID string, after *rowKey, now time.Time) (kindPage, error) {
	rows, next, err := r.indexPage(ctx, clientID, kindHistory, after, now)
	if err != nil {
		return kindPage{}, err
	}
	type visit struct {
		at   int64
		item viewItem
	}
	var visits []visit
	var page kindPage
	for _, row := range rows {
		inner, ok := kindSpecifics(key, clientID, kindHistory, row)
		var h historyFields
		if ok {
			h, ok = decodeHistoryOK(inner)
		}
		if !ok || !h.HasEntry {
			page.Hidden++
			continue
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
	page.Empty = after == nil && len(rows) == 0 && next == ""
	return page, nil
}

func decodeHistoryOK(b []byte) (historyFields, bool) {
	h, err := decodeHistory(b)
	return h, err == nil
}

func (r *syncReader) readReadingList(ctx context.Context, key []byte, clientID string, after *rowKey, now time.Time) (kindPage, error) {
	rows, next, err := r.indexPage(ctx, clientID, kindReadingList, after, now)
	if err != nil {
		return kindPage{}, err
	}
	var page kindPage
	g := viewGroup{}
	for _, row := range rows {
		inner, ok := kindSpecifics(key, clientID, kindReadingList, row)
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

// eachRow reads every row of kind k, up to limit, in batches: fn sees each
// row that is shown, and the batch's bytes are dropped before the next one is
// fetched.
func (r *syncReader) eachRow(ctx context.Context, clientID string, k *viewKind, limit int, now time.Time, fn func(syncRow)) (over bool, err error) {
	keys, over, err := r.allKeys(ctx, clientID, k, limit)
	if err != nil {
		return false, err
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
			if rowShown(row, k, now) {
				fn(row)
			}
		}
	}
	return over, nil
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

func (r *syncReader) readBookmarks(ctx context.Context, key []byte, clientID string, pageN int, now time.Time) (kindPage, error) {
	var page kindPage
	var nodes []*bookmarkNode
	over, err := r.eachRow(ctx, clientID, kindBookmarks, viewBookmarkCap, now, func(row syncRow) {
		inner, ok := kindSpecifics(key, clientID, kindBookmarks, row)
		if !ok {
			page.Hidden++
			return
		}
		b, err := decodeBookmark(inner)
		if err != nil {
			page.Hidden++
			return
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
			return // the root (google_chrome_bookmarks) and other permanent rows are not shown
		}
		nodes = append(nodes, n)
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
	var walk func(f *bookmarkNode, path string, depth int)
	walk = func(f *bookmarkNode, path string, depth int) {
		if reached[f] || depth > viewMaxFolderPath {
			return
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
			for _, m := range marks {
				reached[m] = true
				entries = append(entries, groupedEntry{group, path, newItem(m.title, m.url, "")})
			}
		}
		for _, sub := range folders {
			name := sub.title
			if name == "" {
				name = unnamedFolder
			}
			walk(sub, path+" / "+name, depth+1)
		}
	}
	for _, t := range tops {
		walk(t, t.title, 0)
	}
	var lost []*bookmarkNode
	for _, n := range nodes {
		if !n.folder && !reached[n] {
			lost = append(lost, n)
		}
	}
	sort.SliceStable(lost, func(i, j int) bool { return lessPosition(lost[i], lost[j]) })
	group++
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
	mtime     int64   // the header row's Mtime, or the newest tab row's
	tabs      map[int32]sessionTab
	rest      []sessionTab // tab rows in row order, for a group with no header
}

func (r *syncReader) readTabs(ctx context.Context, key []byte, clientID string, pageN int, now time.Time) (kindPage, error) {
	var page kindPage
	sessions := map[string]*sessionGroup{}
	over, err := r.eachRow(ctx, clientID, kindTabs, viewTabsCap, now, func(row syncRow) {
		inner, ok := kindSpecifics(key, clientID, kindTabs, row)
		if !ok {
			page.Hidden++
			return
		}
		s, err := decodeSession(inner)
		if err != nil {
			page.Hidden++
			return
		}
		g := sessions[s.Tag]
		if g == nil {
			g = &sessionGroup{tabs: map[int32]sessionTab{}}
			sessions[s.Tag] = g
		}
		if s.HasHeader {
			g.hasHeader, g.name, g.order, g.mtime = true, s.Header.ClientName, s.Header.Tabs, row.Mtime
		}
		if s.HasTab {
			g.tabs[s.Tab.TabID] = s.Tab
			g.rest = append(g.rest, s.Tab)
			if !g.hasHeader && row.Mtime > g.mtime {
				g.mtime = row.Mtime
			}
		}
	})
	if err != nil {
		return kindPage{}, err
	}
	page.Truncated = over

	tags := make([]string, 0, len(sessions))
	for tag := range sessions {
		tags = append(tags, tag)
	}
	sort.Slice(tags, func(i, j int) bool {
		a, b := sessions[tags[i]], sessions[tags[j]]
		if a.hasHeader != b.hasHeader {
			return a.hasHeader
		}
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
		var tabs []sessionTab
		if g.hasHeader {
			for _, id := range g.order {
				if t, ok := g.tabs[id]; ok {
					tabs = append(tabs, t)
				}
			}
		} else {
			name = unnamedDevice
			tabs = g.rest
		}
		for _, t := range tabs {
			if nav, ok := t.current(); ok {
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
// start; pageN the bookmarks and tabs' page.
func (r *syncReader) readKind(ctx context.Context, k *viewKind, key []byte, clientID string, after *rowKey, pageN int, now time.Time) (kindPage, error) {
	switch k {
	case kindBookmarks:
		return r.readBookmarks(ctx, key, clientID, pageN, now)
	case kindTabs:
		return r.readTabs(ctx, key, clientID, pageN, now)
	case kindHistory:
		return r.readHistory(ctx, key, clientID, after, now)
	case kindReadingList:
		return r.readReadingList(ctx, key, clientID, after, now)
	}
	return kindPage{}, fmt.Errorf("no such kind")
}
