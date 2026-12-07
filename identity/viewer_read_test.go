package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// dynStandIn is a stand-in DynamoDB for the viewer's tests. It answers Query
// (on the base table, as SyncSummary asks, and on ClientIDDataTypeMtimeIndex
// with begins_with, Limit, ExclusiveStartKey and ScanIndexForward) and
// BatchGetItem, and records every X-Amz-Target and key it is asked for. Any
// other target fails the test (check 6).
type dynStandIn struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	rows       map[string]map[string]map[string]any // ClientID → ID → item
	targets    []string
	asked      []string // "ClientID|ID" of every BatchGetItem key
	queriedCID []string // the ClientID of every Query
	status     int
	unprocess  int       // the next BatchGetItem leaves this many keys unprocessed
	calls      *[]string // a shared order log, when not nil
}

const standInTable = "client-entity-dev"

func newDynStandIn(t *testing.T) *dynStandIn {
	s := &dynStandIn{t: t, rows: map[string]map[string]map[string]any{}, status: http.StatusOK}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(func() {
		s.srv.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, tg := range s.targets {
			if tg != "DynamoDB_20120810.Query" && tg != "DynamoDB_20120810.BatchGetItem" {
				t.Errorf("the viewer asked DynamoDB for %s", tg)
			}
		}
	})
	return s
}

func (s *dynStandIn) client() *dynamoClient {
	u, _ := url.Parse(s.srv.URL)
	return &dynamoClient{endpoint: s.srv.URL, host: u.Host, region: "us-west-2", accessKey: "GOSYNC",
		secretKey: "GOSYNC", table: standInTable, http: &http.Client{Timeout: 2 * time.Second}}
}

func (s *dynStandIn) requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.targets)
}

func (s *dynStandIn) askedFor(cid, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.asked {
		if a == cid+"|"+id {
			return true
		}
	}
	return false
}

func (s *dynStandIn) setStatus(code int) {
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

// put stores a row: ClientID, ID, DataType, Mtime, DataTypeMtime and
// Specifics, and any extra attributes as DynamoDB JSON.
func (s *dynStandIn) put(cid, id string, dt uint64, mtime int64, specifics []byte, extra map[string]any) {
	s.putDTM(cid, id, dt, fmt.Sprintf("%d#%d", dt, mtime), mtime, specifics, extra)
}

func (s *dynStandIn) putDTM(cid, id string, dt uint64, dtm string, mtime int64, specifics []byte, extra map[string]any) {
	item := map[string]any{
		"ClientID":      map[string]string{"S": cid},
		"ID":            map[string]string{"S": id},
		"DataType":      map[string]string{"N": strconv.FormatUint(dt, 10)},
		"Mtime":         map[string]string{"N": strconv.FormatInt(mtime, 10)},
		"DataTypeMtime": map[string]string{"S": dtm},
		"Specifics":     map[string]string{"B": base64.StdEncoding.EncodeToString(specifics)},
	}
	for k, v := range extra {
		item[k] = v
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows[cid] == nil {
		s.rows[cid] = map[string]map[string]any{}
	}
	s.rows[cid][id] = item
}

func sAttr(item map[string]any, name string) string {
	m, _ := item[name].(map[string]string)
	return m["S"]
}

func (s *dynStandIn) serve(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get("X-Amz-Target")
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = append(s.targets, target)
	if s.calls != nil {
		*s.calls = append(*s.calls, "table")
	}
	if s.status != http.StatusOK {
		w.WriteHeader(s.status)
		return
	}
	switch target {
	case "DynamoDB_20120810.Query":
		s.query(w, body)
	case "DynamoDB_20120810.BatchGetItem":
		s.batchGet(w, body)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

type avS struct {
	S string `json:"S"`
}

func (s *dynStandIn) query(w http.ResponseWriter, body []byte) {
	var q struct {
		IndexName                 string
		KeyConditionExpression    string
		ExpressionAttributeValues map[string]avS
		Limit                     int
		ScanIndexForward          *bool
		ExclusiveStartKey         map[string]avS
	}
	if err := json.Unmarshal(body, &q); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	cid := q.ExpressionAttributeValues[":c"].S
	s.queriedCID = append(s.queriedCID, cid)
	var items []map[string]any
	for _, it := range s.rows[cid] {
		items = append(items, it)
	}
	if q.IndexName == "" { // the base table, as SyncSummary asks: everything, one page
		json.NewEncoder(w).Encode(map[string]any{"Items": items})
		return
	}
	if q.IndexName != viewIndexName || !strings.Contains(q.KeyConditionExpression, "begins_with(") {
		s.t.Errorf("query: index %q, condition %q", q.IndexName, q.KeyConditionExpression)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	prefix := q.ExpressionAttributeValues[":p"].S
	var match []map[string]any
	for _, it := range items {
		if strings.HasPrefix(sAttr(it, "DataTypeMtime"), prefix) {
			match = append(match, it)
		}
	}
	less := func(a, b map[string]any) bool {
		if x, y := sAttr(a, "DataTypeMtime"), sAttr(b, "DataTypeMtime"); x != y {
			return x < y
		}
		return sAttr(a, "ID") < sAttr(b, "ID")
	}
	forward := q.ScanIndexForward == nil || *q.ScanIndexForward
	sort.Slice(match, func(i, j int) bool {
		if forward {
			return less(match[i], match[j])
		}
		return less(match[j], match[i])
	})
	if sk := q.ExclusiveStartKey; sk != nil {
		start := map[string]any{"DataTypeMtime": map[string]string{"S": sk["DataTypeMtime"].S}, "ID": map[string]string{"S": sk["ID"].S}}
		i := 0
		for i < len(match) && (forward && !less(start, match[i]) || !forward && !less(match[i], start)) {
			i++
		}
		match = match[i:]
	}
	var lek map[string]any
	if q.Limit > 0 && len(match) >= q.Limit {
		match = match[:q.Limit]
		last := match[len(match)-1]
		lek = map[string]any{"ClientID": last["ClientID"], "ID": last["ID"], "DataTypeMtime": last["DataTypeMtime"]}
	}
	out := make([]map[string]any, 0, len(match))
	for _, it := range match {
		out = append(out, map[string]any{"ClientID": it["ClientID"], "ID": it["ID"], "DataTypeMtime": it["DataTypeMtime"]})
	}
	resp := map[string]any{"Items": out}
	if lek != nil {
		resp["LastEvaluatedKey"] = lek
	}
	json.NewEncoder(w).Encode(resp)
}

func (s *dynStandIn) batchGet(w http.ResponseWriter, body []byte) {
	var q struct {
		RequestItems map[string]struct {
			Keys []map[string]avS
		}
	}
	if err := json.Unmarshal(body, &q); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	keys := q.RequestItems[standInTable].Keys
	if len(keys) > viewBatchSize {
		s.t.Errorf("BatchGetItem with %d keys", len(keys))
	}
	var items []map[string]any
	var unprocessed []map[string]avS
	for i, k := range keys {
		if i < s.unprocess {
			unprocessed = append(unprocessed, k)
			continue
		}
		cid, id := k["ClientID"].S, k["ID"].S
		s.asked = append(s.asked, cid+"|"+id)
		if it, ok := s.rows[cid][id]; ok {
			items = append(items, it)
		}
	}
	s.unprocess = 0
	resp := map[string]any{"Responses": map[string]any{standInTable: items}}
	if len(unprocessed) > 0 {
		resp["UnprocessedKeys"] = map[string]any{standInTable: map[string]any{"Keys": unprocessed}}
	}
	json.NewEncoder(w).Encode(resp)
}

// --- Specifics builders (entity_specifics.proto and each kind's proto) -----

func bookmarkSpec(guid, parent, title, u string, folder bool, pos []byte) []byte {
	typ := uint64(1) // URL
	if folder {
		typ = bookmarkTypeFolder
	}
	parts := [][]byte{pbStr(10, guid), pbStr(14, parent), pbStr(11, title), pbVar(15, typ)}
	if u != "" {
		parts = append(parts, pbStr(1, u))
	}
	if pos != nil {
		parts = append(parts, pbMsg(16, pbBytes(4, pos)))
	}
	return pbMsg(32904, parts...)
}

func historySpec(visitUnixMicros int64, title, u string) []byte {
	return pbMsg(963985, pbVar(1, uint64(visitUnixMicros+windowsEpochDelta)), pbMsg(3, pbStr(2, "https://redirect.example/"), pbStr(3, "redirected")), pbMsg(3, pbStr(2, u), pbStr(3, title)))
}

func readingSpec(title, u string, status uint64) []byte {
	return pbMsg(411028, pbStr(2, title), pbStr(3, u), pbVar(6, status))
}

func tabHeaderSpec(tag, name string, tabs ...int32) []byte {
	var ids [][]byte
	for _, id := range tabs {
		ids = append(ids, pbVar(4, uint64(id)))
	}
	return pbMsg(50119, pbStr(1, tag), pbMsg(2, pbMsg(2, ids...), pbStr(3, name)))
}

func tabSpec(tag string, id, current int32, navs ...[2]string) []byte {
	parts := [][]byte{pbVar(1, uint64(id)), pbVar(4, uint64(current))}
	for _, n := range navs {
		parts = append(parts, pbMsg(7, pbStr(2, n[1]), pbStr(4, n[0])))
	}
	return pbMsg(50119, pbStr(1, tag), pbMsg(3, parts...))
}

// --- Reader tests -------------------------------------------------------

const readerCID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func readerFor(t *testing.T) (*dynStandIn, *syncReader) {
	s := newDynStandIn(t)
	return s, &syncReader{d: s.client()}
}

func texts(p kindPage) []string {
	var out []string
	for _, g := range p.Groups {
		for _, it := range g.Items {
			out = append(out, g.Heading+"|"+it.Text+"|"+it.Meta)
		}
	}
	return out
}

func readOK(t *testing.T, r *syncReader, k *viewKind, key []byte, after *rowKey, page int) kindPage {
	t.Helper()
	p, err := r.readKind(context.Background(), k, rowOpener{clientID: readerCID, key: key}, after, page, time.Now())
	if err != nil {
		t.Fatalf("%s: %v", k.path, err)
	}
	return p
}

// R (check 12): folders as headings in position order, nested paths, empty
// folders, lost bookmarks and a loop.
func TestReadBookmarks(t *testing.T) {
	s, r := readerFor(t)
	bar, other := topFolders[0].uuid, topFolders[1].uuid
	tag := func(v string) map[string]any {
		return map[string]any{"ServerDefinedUniqueTag": map[string]string{"S": v}}
	}
	s.put(readerCID, "root", 32904, 1, bookmarkSpec("00000000-0000-4000-a000-000000000001", "", "root", "", true, nil), tag("google_chrome_bookmarks"))
	s.put(readerCID, "bar", 32904, 1, bookmarkSpec(bar, "", "Bookmarks Bar", "", true, nil), tag("bookmark_bar"))
	s.put(readerCID, "other", 32904, 1, bookmarkSpec(other, "", "Other", "", true, nil), tag("other_bookmarks"))
	// Seeded out of position order.
	s.put(readerCID, "b3", 32904, 5, bookmarkSpec("g-b3", bar, "Third", "https://3.example/", false, []byte{0x30}), nil)
	s.put(readerCID, "b1", 32904, 6, bookmarkSpec("g-b1", bar, "First", "https://1.example/", false, []byte{0x10}), nil)
	s.put(readerCID, "work", 32904, 7, bookmarkSpec("g-work", bar, "Work", "", true, []byte{0x20}), nil)
	s.put(readerCID, "deep", 32904, 7, bookmarkSpec("g-deep", "g-work", "Deep", "", true, []byte{0x01}), nil)
	s.put(readerCID, "w1", 32904, 8, bookmarkSpec("g-w1", "g-work", "Work one", "https://w.example/", false, nil), nil)
	s.put(readerCID, "d1", 32904, 8, bookmarkSpec("g-d1", "g-deep", "Deep one", "https://d.example/", false, []byte{0x05}), nil)
	s.put(readerCID, "empty", 32904, 9, bookmarkSpec("g-empty", bar, "Empty", "", true, []byte{0x40}), nil)
	s.put(readerCID, "o1", 32904, 2, bookmarkSpec("g-o1", other, "", "https://o.example/", false, nil), nil)
	s.put(readerCID, "lost", 32904, 3, bookmarkSpec("g-lost", "no-such-folder", "Lost", "https://lost.example/", false, nil), nil)
	s.put(readerCID, "loopA", 32904, 3, bookmarkSpec("g-la", "g-lb", "Loop A", "", true, nil), nil)
	s.put(readerCID, "loopB", 32904, 3, bookmarkSpec("g-lb", "g-la", "Loop B", "", true, nil), nil)
	s.put(readerCID, "self", 32904, 3, bookmarkSpec("g-self", "g-self", "Self", "", true, nil), nil)
	s.put(readerCID, "inloop", 32904, 3, bookmarkSpec("g-il", "g-la", "In loop", "https://loop.example/", false, nil), nil)

	done := make(chan kindPage, 1)
	go func() { done <- readOK(t, r, kindBookmarks, nil, nil, 1) }()
	var p kindPage
	select {
	case p = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a folder loop hung the read")
	}
	want := []string{
		"Bookmarks bar|First|", "Bookmarks bar|Third|",
		"Bookmarks bar / Work|Work one|",
		"Bookmarks bar / Work / Deep|Deep one|",
		"Other bookmarks|https://o.example/|",
		"Folder not found|In loop|", "Folder not found|Lost|",
	}
	if got := texts(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("bookmarks:\n got %q\nwant %q", got, want)
	}
	if p.Hidden != 0 || p.Empty || p.Next != "" {
		t.Fatalf("page %+v", p)
	}
}

// R (check 13): newest visit first, the last redirect entry, UTC time.
func TestReadHistory(t *testing.T) {
	s, r := readerFor(t)
	at := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	s.put(readerCID, "h1", 963985, 300, historySpec(at.Add(-2*time.Hour).UnixMicro(), "Oldest", "https://old.example/"), nil)
	s.put(readerCID, "h2", 963985, 100, historySpec(at.UnixMicro(), "Newest", "https://new.example/"), nil)
	s.put(readerCID, "h3", 963985, 200, historySpec(at.Add(-time.Hour).UnixMicro(), "Middle", "https://mid.example/"), nil)
	p := readOK(t, r, kindHistory, nil, nil, 1)
	want := []string{
		"|Newest|Dec 1, 2026, 09:30 UTC", "|Middle|Dec 1, 2026, 08:30 UTC", "|Oldest|Dec 1, 2026, 07:30 UTC",
	}
	if got := texts(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("history:\n got %q\nwant %q", got, want)
	}
	if p.Groups[0].Items[0].URL != "https://new.example/" {
		t.Fatal("not the last redirect entry's URL")
	}
}

// R (check 14): device groups, closed tabs, the current navigation. A
// session without a header row shows nothing: its tab rows may be closed
// tabs, and only a header says which tabs are open.
func TestReadTabs(t *testing.T) {
	s, r := readerFor(t)
	s.put(readerCID, "ha", 50119, 200, tabHeaderSpec("sa", "Mac", 2, 1), nil)
	s.put(readerCID, "ta1", 50119, 10, tabSpec("sa", 1, 0, [2]string{"A one", "https://a1.example/"}), nil)
	s.put(readerCID, "ta2", 50119, 11, tabSpec("sa", 2, 1, [2]string{"Back", "https://back.example/"}, [2]string{"A two", "https://a2.example/"}), nil)
	s.put(readerCID, "ta3", 50119, 12, tabSpec("sa", 3, 0, [2]string{"Closed", "https://closed.example/"}), nil)
	s.put(readerCID, "hb", 50119, 100, tabHeaderSpec("sb", "Mac", 7), nil)
	s.put(readerCID, "tb7", 50119, 13, tabSpec("sb", 7, 5, [2]string{"B seven", "https://b7.example/"}), nil)
	s.put(readerCID, "tc", 50119, 14, tabSpec("sc", 1, 0, [2]string{"Orphan", "https://orphan.example/"}), nil)
	p := readOK(t, r, kindTabs, nil, nil, 1)
	if len(p.Groups) != 2 {
		t.Fatalf("groups: %+v", p.Groups)
	}
	want := []string{"Mac|A two|", "Mac|A one|", "Mac|B seven|"}
	if got := texts(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("tabs:\n got %q\nwant %q", got, want)
	}
}

// R (checks 7, 8): paging by after and by page; deleted and expired rows
// are on no page and in no count.
func TestReadPagingAndDropped(t *testing.T) {
	s, r := readerFor(t)
	for i := range 450 {
		s.put(readerCID, fmt.Sprintf("r%03d", i), 411028, int64(1000+i), readingSpec(fmt.Sprintf("Item %d", i), "https://r.example/", 0), nil)
	}
	seen := map[string]bool{}
	var after *rowKey
	var sizes []int
	for range 3 {
		p := readOK(t, r, kindReadingList, nil, after, 1)
		n := 0
		for _, g := range p.Groups {
			for _, it := range g.Items {
				if seen[it.Text] {
					t.Fatalf("%s twice", it.Text)
				}
				seen[it.Text] = true
				n++
			}
		}
		sizes = append(sizes, n)
		if p.Next == "" {
			break
		}
		k, err := decodeAfter(strings.TrimPrefix(p.Next, "after="))
		if err != nil {
			t.Fatal(err)
		}
		after = &k
	}
	if !reflect.DeepEqual(sizes, []int{200, 200, 50}) {
		t.Fatalf("page sizes %v", sizes)
	}

	s2, r2 := readerFor(t)
	_ = s2
	del := map[string]any{"Deleted": map[string]bool{"BOOL": true}}
	past := map[string]any{"ExpirationTime": map[string]string{"N": strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)}}
	future := map[string]any{"ExpirationTime": map[string]string{"N": strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)}}
	s2.put(readerCID, "live", 963985, 1, historySpec(time.Now().UnixMicro(), "Live", "https://live.example/"), future)
	s2.put(readerCID, "gone", 963985, 2, []byte("not even specifics"), del)
	s2.put(readerCID, "old", 963985, 3, []byte("not even specifics"), past)
	p := readOK(t, r2, kindHistory, nil, nil, 1)
	if got := texts(p); len(got) != 1 || !strings.Contains(got[0], "Live") || p.Hidden != 0 {
		t.Fatalf("history with dropped rows: %q hidden %d", got, p.Hidden)
	}
}

// R: an index key whose row is unprocessed at first is asked for again.
func TestReadUnprocessedKeys(t *testing.T) {
	s, r := readerFor(t)
	for i := range 5 {
		s.put(readerCID, fmt.Sprintf("r%d", i), 411028, int64(i), readingSpec(fmt.Sprintf("R%d", i), "https://r.example/", 0), nil)
	}
	s.unprocess = 3
	if p := readOK(t, r, kindReadingList, nil, nil, 1); len(texts(p)) != 5 {
		t.Fatalf("got %d items", len(texts(p)))
	}
}

func TestDecodeAfter(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	if k, err := decodeAfter(encodeAfter(rowKey{ID: "id-1", Mtime: "123"})); err != nil || k.ID != "id-1" || k.Mtime != "123" {
		t.Fatalf("round trip: %+v %v", k, err)
	}
	for _, bad := range []string{"!!!", enc("12a|id"), enc("|id"), enc("1|"), enc("12345678901234567890|id"),
		enc("1|" + strings.Repeat("x", 257)), enc("no separator")} {
		if _, err := decodeAfter(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// readSource is a file of this package's source.
func readSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// R (check 6): the viewer's files never name a DynamoDB write.
func TestViewerSourceReadOnly(t *testing.T) {
	for _, f := range []string{"viewer.go", "viewer_read.go", "seal.go", "pbwire.go"} {
		src := readSource(t, f)
		for _, bad := range []string{"PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem", "TransactWrite"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s contains %s", f, bad)
			}
		}
	}
}

// --- Bounded memory (one account cannot run identity out of memory) --------

// R: one folder with a title of about 390 KB holding 2,450 sub-folders of one
// bookmark each, about 1 MB stored. Before the caps, every sub-folder built a
// heading holding the whole title, and one view allocated about 1 GB and
// kept 200 of those headings (about 78 MB) on page 1. Now every heading is
// at most viewMaxHeading bytes and the whole view allocates a bounded amount.
func TestReadHostileBookmarksBounded(t *testing.T) {
	s, r := readerFor(t)
	bar := topFolders[0].uuid
	huge := strings.Repeat("Ä", 195_000) // 390,000 bytes, a two-byte rune each
	s.put(readerCID, "huge", 32904, 1, bookmarkSpec("g-huge", bar, huge, "", true, []byte{1}), nil)
	const subs = 2450
	for i := range subs {
		pos := []byte{byte(i >> 8), byte(i)}
		s.put(readerCID, fmt.Sprintf("f%04d", i), 32904, int64(2+i), bookmarkSpec(fmt.Sprintf("g-f%d", i), "g-huge", fmt.Sprintf("Sub %d", i), "", true, pos), nil)
		s.put(readerCID, fmt.Sprintf("m%04d", i), 32904, int64(2+i), bookmarkSpec(fmt.Sprintf("g-m%d", i), fmt.Sprintf("g-f%d", i), fmt.Sprintf("Mark %d", i), "https://m.example/", false, nil), nil)
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p := readOK(t, r, kindBookmarks, nil, nil, 1)
	runtime.ReadMemStats(&after)

	if p.Truncated || len(texts(p)) != viewPageSize || p.Next != pageQuery(2) {
		t.Fatalf("page 1: %d items, next %q, truncated %v", len(texts(p)), p.Next, p.Truncated)
	}
	kept := 0
	for _, g := range p.Groups {
		if len(g.Heading) > viewMaxHeading+len(textEllipsis) {
			t.Fatalf("a heading of %d bytes", len(g.Heading))
		}
		if !utf8.ValidString(g.Heading) {
			t.Fatal("a heading was cut inside a character")
		}
		kept += len(g.Heading)
	}
	if kept > viewPageSize*(viewMaxHeading+len(textEllipsis)) {
		t.Fatalf("page 1 keeps %d bytes of headings", kept)
	}
	// Everything the read allocated, the stand-in table's answers included.
	// Without the caps this is about 1 GB.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 256<<20 {
		t.Fatalf("one view allocated %d MB", alloc>>20)
	}
}

// R: a view that would keep more than its budget is an error (the 503 page),
// never a partial page.
func TestReadBudget(t *testing.T) {
	s, r := readerFor(t)
	long := "https://long.example/" + strings.Repeat("a", viewMaxURL)
	for i := range 50 {
		s.put(readerCID, fmt.Sprintf("r%02d", i), 411028, int64(i), readingSpec(strings.Repeat("t", viewMaxTitle), long, 0), nil)
	}
	r.budget = 100 << 10 // 50 items of about 9 KB each do not fit in 100 KB
	if _, err := r.readKind(context.Background(), kindReadingList, rowOpener{clientID: readerCID}, nil, 1, time.Now()); !errors.Is(err, errViewBudget) {
		t.Fatalf("over the budget: %v", err)
	}
	r.budget = 0
	p := readOK(t, r, kindReadingList, nil, nil, 1)
	it := p.Groups[0].Items[0]
	if len(it.Text) > viewMaxTitle || !textCut(it.URL, viewMaxURL) || it.Link {
		t.Fatalf("a cut item: text %d bytes, URL %d bytes, link %v", len(it.Text), len(it.URL), it.Link)
	}
}

// R: the whole-kind reads read newest first, so over the cap it is the
// oldest rows that are left out.
func TestReadAllKeysNewestFirst(t *testing.T) {
	s, r := readerFor(t)
	for i := range 5 {
		s.put(readerCID, fmt.Sprintf("r%d", i), 411028, int64(100+i), readingSpec("x", "https://x.example/", 0), nil)
	}
	keys, over, err := r.allKeys(context.Background(), readerCID, kindReadingList, 3)
	if err != nil || !over {
		t.Fatalf("allKeys: %v over %v", err, over)
	}
	var ids []string
	for _, k := range keys {
		ids = append(ids, k.ID)
	}
	if !reflect.DeepEqual(ids, []string{"r4", "r3", "r2"}) {
		t.Fatalf("keys %v", ids)
	}
}

// R: a device whose header row does not open shows none of its tab rows.
func TestReadTabsHeaderNotShown(t *testing.T) {
	s, r := readerFor(t)
	s.put(readerCID, "h", 50119, 20, []byte("not specifics"), nil)
	s.put(readerCID, "t1", 50119, 10, tabSpec("sa", 1, 0, [2]string{"Freed tab", "https://freed.example/"}), nil)
	p := readOK(t, r, kindTabs, nil, nil, 1)
	if len(texts(p)) != 0 || p.Hidden != 1 || !p.Empty {
		t.Fatalf("tabs: %q hidden %d", texts(p), p.Hidden)
	}
}

// --- History delete directives ----------------------------------------------

// history_delete_directive_specifics.proto, in EntitySpecifics field 150251:
// global_id_directive 1 (global_id 1, start_time_usec 2, end_time_usec 3),
// time_range_directive 2 (start_time_usec 1, end_time_usec 2), url_directive
// 3 (url 1, end_time_usec 2).
func globalIDDirective(from, to time.Time, visits ...time.Time) []byte {
	var ids []byte
	for _, v := range visits {
		ids = append(ids, pbVar(1, uint64(v.UnixMicro()+windowsEpochDelta))...)
	}
	return pbMsg(150251, pbMsg(1, ids, pbVar(2, uint64(from.UnixMicro())), pbVar(3, uint64(to.UnixMicro()))))
}

func rangeDirective(from, to time.Time) []byte {
	return pbMsg(150251, pbMsg(2, pbVar(1, uint64(from.UnixMicro())), pbVar(2, uint64(to.UnixMicro()))))
}

func urlDirective(u string, until time.Time) []byte {
	return pbMsg(150251, pbMsg(3, pbStr(1, u), pbVar(2, uint64(until.UnixMicro()))))
}

func TestReadHistoryDeleteDirectives(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	seed := func(s *dynStandIn) {
		for i := range 6 {
			s.put(readerCID, fmt.Sprintf("h%d", i), 963985, int64(10+i),
				historySpec(at.Add(time.Duration(i)*time.Hour).UnixMicro(), fmt.Sprintf("Visit %d", i), fmt.Sprintf("https://v%d.example/", i)), nil)
		}
	}
	visit := func(i int) time.Time { return at.Add(time.Duration(i) * time.Hour) }
	shown := func(p kindPage) []string {
		var out []string
		for _, s := range texts(p) {
			out = append(out, strings.Split(s, "|")[1])
		}
		sort.Strings(out)
		return out
	}
	del := map[string]any{"Deleted": map[string]bool{"BOOL": true}}

	cases := []struct {
		name       string
		directives map[string][]byte
		extra      map[string]map[string]any
		want       []string
		hidden     int
	}{
		{"none", nil, nil, []string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"global ids", map[string][]byte{"d": globalIDDirective(visit(0), visit(5), visit(1), visit(4))}, nil,
			[]string{"Visit 0", "Visit 2", "Visit 3", "Visit 5"}, 0},
		{"global ids, the range's ends inclusive", map[string][]byte{"d": globalIDDirective(visit(1), visit(4), visit(1), visit(4))}, nil,
			[]string{"Visit 0", "Visit 2", "Visit 3", "Visit 5"}, 0},
		{"a global id outside its directive's range hides nothing",
			map[string][]byte{"d": globalIDDirective(visit(2), visit(3), visit(1), visit(4))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"a global-ID directive without both ends is not applied",
			map[string][]byte{"d": pbMsg(150251, pbMsg(1, pbVar(1, uint64(visit(1).UnixMicro()+windowsEpochDelta)), pbVar(2, 0)))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"time range, both ends inclusive", map[string][]byte{"d": rangeDirective(visit(2), visit(3))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 4", "Visit 5"}, 0},
		{"a time range whose start is not before its end is not applied",
			map[string][]byte{"d1": rangeDirective(visit(2), visit(2)), "d2": rangeDirective(visit(4), visit(3))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"a URL directive without its end time is not applied",
			map[string][]byte{"d": pbMsg(150251, pbMsg(3, pbStr(1, "https://v0.example/")))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"url up to a time", map[string][]byte{
			"d1": urlDirective("https://v0.example/", visit(0)),       // the visit is at the end time: deleted
			"d2": urlDirective("https://v5.example/", visit(4)),       // the visit is after it: kept
			"d3": urlDirective("https://redirect.example/", visit(1)), // an earlier redirect entry's url
		}, nil, []string{"Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"clear all", map[string][]byte{"d": rangeDirective(time.UnixMicro(0), at.Add(24*time.Hour))}, nil, nil, 0},
		{"a deleted directive that still holds its content applies",
			map[string][]byte{"d": globalIDDirective(visit(0), visit(0), visit(0))}, map[string]map[string]any{"d": del},
			[]string{"Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
		{"a directive that does not open hides nothing and is counted",
			map[string][]byte{"bad": []byte("not specifics"), "gone": []byte("not specifics either")},
			map[string]map[string]any{"gone": del},
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 1},
		{"a range with one end is not applied",
			map[string][]byte{"d": pbMsg(150251, pbMsg(2, pbVar(1, 0)))}, nil,
			[]string{"Visit 0", "Visit 1", "Visit 2", "Visit 3", "Visit 4", "Visit 5"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, r := readerFor(t)
			seed(s)
			for id, spec := range c.directives {
				s.put(readerCID, id, 150251, 100, spec, c.extra[id])
			}
			p := readOK(t, r, kindHistory, nil, nil, 1)
			if got := shown(p); !reflect.DeepEqual(got, c.want) || p.Hidden != c.hidden {
				t.Fatalf("shown %q hidden %d, want %q hidden %d", got, p.Hidden, c.want, c.hidden)
			}
		})
	}

	// The directives are read only to filter: no directive is shown, and
	// more of them than the cap is the 503 page rather than a page that
	// might show deleted history.
	s, r := readerFor(t)
	seed(s)
	for i := range viewDirectiveCap + 1 {
		s.put(readerCID, fmt.Sprintf("d%05d", i), 150251, int64(i), globalIDDirective(visit(0), visit(0), visit(0)), nil)
	}
	if _, err := r.readKind(context.Background(), kindHistory, rowOpener{clientID: readerCID}, nil, 1, time.Now()); !errors.Is(err, errViewDirectives) {
		t.Fatalf("over the directive cap: %v", err)
	}
}

// R: a global-ID directive with Chromium's meaning (ExpireHistoryForTimes):
// within its range, the URLs of the visits it lists, then every visit in the
// range to one of those URLs, wherever in the history its rows are.
func TestReadHistoryGlobalIDByURL(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	visit := func(i int) time.Time { return at.Add(time.Duration(i) * time.Hour) }
	s, r := readerFor(t)
	// The listed visit (A) is the oldest row, on page 2; the unlisted visit to
	// the same URL (B) is the newest, on page 1. Every row's first redirect
	// entry is https://redirect.example/ (historySpec): only the final URL
	// counts.
	s.put(readerCID, "a", 963985, 1, historySpec(visit(1).UnixMicro(), "A", "https://same.example/"), nil)
	for i := range 250 {
		s.put(readerCID, fmt.Sprintf("f%03d", i), 963985, int64(10+i),
			historySpec(visit(20).UnixMicro()+int64(i), fmt.Sprintf("Filler %d", i), fmt.Sprintf("https://f%d.example/", i)), nil)
	}
	s.put(readerCID, "b", 963985, 1000, historySpec(visit(2).UnixMicro(), "B", "https://same.example/"), nil)
	s.put(readerCID, "c", 963985, 1001, historySpec(visit(6).UnixMicro(), "C", "https://same.example/"), nil) // outside the range
	s.put(readerCID, "d", 963985, 1002, historySpec(visit(3).UnixMicro(), "D", "https://other.example/"), nil)
	s.put(readerCID, "dir", 150251, 2000, globalIDDirective(visit(0), visit(4), visit(1)), nil)

	shown := map[string]bool{}
	var after *rowKey
	for {
		p := readOK(t, r, kindHistory, nil, after, 1)
		for _, x := range texts(p) {
			shown[strings.Split(x, "|")[1]] = true
		}
		if p.Next == "" {
			break
		}
		k, err := decodeAfter(strings.TrimPrefix(p.Next, "after="))
		if err != nil {
			t.Fatal(err)
		}
		after = &k
	}
	if shown["A"] || shown["B"] || !shown["C"] || !shown["D"] || len(shown) != 252 {
		t.Fatalf("A %v B %v C %v D %v, %d shown", shown["A"], shown["B"], shown["C"], shown["D"], len(shown))
	}
}

// R: the history read that finds a global-ID directive's URLs is capped. Past
// the cap the page is the 503 page; with no global-ID directive it is not read.
func TestReadHistoryGlobalIDScanCap(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s, r := readerFor(t)
	for i := range viewHistoryScanCap + 1 {
		s.put(readerCID, fmt.Sprintf("h%05d", i), 963985, int64(i), historySpec(at.UnixMicro()+int64(i), "V", "https://v.example/"), nil)
	}
	s.put(readerCID, "dir", 150251, 1, rangeDirective(at.Add(-time.Hour), at.Add(-time.Minute)), nil)
	if p := readOK(t, r, kindHistory, nil, nil, 1); len(texts(p)) != viewPageSize {
		t.Fatalf("no global-ID directive: %d shown", len(texts(p)))
	}
	s.put(readerCID, "dir2", 150251, 2, globalIDDirective(at, at, at), nil)
	if _, err := r.readKind(context.Background(), kindHistory, rowOpener{clientID: readerCID}, nil, 1, time.Now()); !errors.Is(err, errViewHistoryScan) {
		t.Fatalf("over the history scan cap: %v", err)
	}
}

// R: a directive is matched whole. No redirect entry, visit id or URL is
// left out because of a cap; a directive set that would keep more than the
// view's budget is the 503 page, never a page that might show deleted history.
func TestReadHistoryDeleteDirectivesUncut(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	visit := func(i int) time.Time { return at.Add(time.Duration(i) * time.Hour) }
	longURL := "https://long.example/" + strings.Repeat("a", 2*viewMaxURL)
	// A chain of 40 redirect entries; entry n has url https://hop<n>.example/.
	chain := func(i int, last string, extra map[int]string) []byte {
		b := pbVar(1, uint64(visit(i).UnixMicro()+windowsEpochDelta))
		for n := range 40 {
			u := fmt.Sprintf("https://hop%d-%d.example/", i, n)
			if x, ok := extra[n]; ok {
				u = x
			}
			if n == 39 {
				u = last
			}
			b = append(b, pbMsg(3, pbStr(2, u), pbStr(3, fmt.Sprintf("Visit %d", i)))...)
		}
		return pbMsg(963985, b)
	}
	seed := func(s *dynStandIn) {
		s.put(readerCID, "h0", 963985, 10, chain(0, "https://end0.example/", nil), nil)
		s.put(readerCID, "h1", 963985, 11, chain(1, "https://end1.example/", map[int]string{38: longURL}), nil)
		s.put(readerCID, "h2", 963985, 12, chain(2, longURL+"b", nil), nil)
		s.put(readerCID, "h3", 963985, 13, historySpec(visit(3).UnixMicro(), "Visit 3", "https://v3.example/"), nil)
		s.put(readerCID, "h4", 963985, 14, historySpec(visit(4).UnixMicro(), "Visit 4", "https://v4.example/"), nil)
	}
	many := func(n int, last time.Time) []byte {
		ids := make([]byte, 0, 9*n)
		for i := range n - 1 {
			ids = binary.AppendUvarint(ids, uint64(i+1))
		}
		ids = binary.AppendUvarint(ids, uint64(last.UnixMicro()+windowsEpochDelta))
		return pbMsg(150251, pbMsg(1, pbBytes(1, ids), pbVar(2, 0), pbVar(3, uint64(visit(5).UnixMicro()))))
	}
	shown := func(p kindPage) []string {
		var out []string
		for _, s := range texts(p) {
			out = append(out, strings.Split(s, "|")[1])
		}
		sort.Strings(out)
		return out
	}

	s, r := readerFor(t)
	seed(s)
	s.put(readerCID, "d0", 150251, 100, urlDirective("https://hop0-35.example/", visit(0)), nil) // the 36th entry
	s.put(readerCID, "d1", 150251, 101, urlDirective(longURL, visit(1)), nil)                    // a URL over viewMaxURL, at the 39th entry
	s.put(readerCID, "d2", 150251, 102, urlDirective(longURL+"b", visit(2)), nil)                // the last entry, over viewMaxURL
	s.put(readerCID, "d3", 150251, 103, many(10000, visit(3)), nil)                              // the 10,000th visit id
	p := readOK(t, r, kindHistory, nil, nil, 1)
	if got := shown(p); !reflect.DeepEqual(got, []string{"Visit 4"}) || p.Hidden != 0 {
		t.Fatalf("uncut directives: shown %q hidden %d", got, p.Hidden)
	}

	// The cut URL prefix is no match: only the whole URL is.
	s, r = readerFor(t)
	seed(s)
	s.put(readerCID, "d", 150251, 100, urlDirective(longURL[:viewMaxURL], visit(4)), nil)
	if got := shown(readOK(t, r, kindHistory, nil, nil, 1)); len(got) != 5 {
		t.Fatalf("a prefix of a long URL matched: %q", got)
	}

	// Over the budget: the 503 page.
	s, r = readerFor(t)
	seed(s)
	r.budget = 1 << 20
	s.put(readerCID, "d", 150251, 100, many((1<<20)/viewDirectiveIDCost+1, visit(3)), nil)
	if _, err := r.readKind(context.Background(), kindHistory, rowOpener{clientID: readerCID}, nil, 1, time.Now()); !errors.Is(err, errViewBudget) {
		t.Fatalf("directives over the budget: %v", err)
	}
}

// R: a directive Chromium ignores is not charged to the view's budget, so it
// cannot turn the history page into the 503 page; a valid one of the same
// size still does.
func TestReadHistoryIgnoredDirectivesCostNothing(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const budget = 1 << 20
	n := budget/viewDirectiveIDCost + 1
	ids := make([]byte, 0, 9*n)
	for i := range n {
		ids = binary.AppendUvarint(ids, uint64(i+1))
	}
	longURL := "https://big.example/" + strings.Repeat("a", budget)
	// A global-ID directive without its range, and a URL directive without
	// an end time: Chromium ignores both (delete_directive_handler.cc:243-247
	// and :368).
	gidNoRange := pbMsg(150251, pbMsg(1, pbBytes(1, ids)))
	urlNoEnd := pbMsg(150251, pbMsg(3, pbStr(1, longURL)))
	seed := func() (*dynStandIn, *syncReader) {
		s, r := readerFor(t)
		r.budget = budget
		s.put(readerCID, "h0", 963985, 10, historySpec(at.UnixMicro(), "Visit 0", "https://v0.example/"), nil)
		return s, r
	}
	read := func(r *syncReader) (kindPage, error) {
		return r.readKind(context.Background(), kindHistory, rowOpener{clientID: readerCID}, nil, 1, time.Now())
	}

	s, r := seed()
	s.put(readerCID, "d0", 150251, 100, gidNoRange, nil)
	s.put(readerCID, "d1", 150251, 101, urlNoEnd, nil)
	p, err := read(r)
	if err != nil {
		t.Fatalf("ignored directives: %v", err)
	}
	if got := texts(p); len(got) != 1 || p.Hidden != 0 {
		t.Fatalf("ignored directives hid or counted: %q hidden %d", got, p.Hidden)
	}

	// The same payloads, valid: each alone is over the budget.
	for name, spec := range map[string][]byte{
		"global id": pbMsg(150251, pbMsg(1, pbBytes(1, ids), pbVar(2, 0), pbVar(3, uint64(at.UnixMicro())))),
		"url":       urlDirective(longURL, at),
	} {
		s, r := seed()
		s.put(readerCID, "d", 150251, 100, spec, nil)
		if _, err := read(r); !errors.Is(err, errViewBudget) {
			t.Fatalf("valid %s directive over the budget: %v", name, err)
		}
	}
}

// R: what the viewer cannot hide (ADR 0013, "What the history page cannot
// hide"). Each device processes its stored directives at every start and
// then deletes them; the deletion commit carries only the type's empty field
// (commit_contribution_impl.cc), and go-sync's UpdateSyncEntity writes that
// over the row's Specifics. The viewer then has nothing to match, so the
// visit shows again until it expires; this pins that such a row is neither
// an error nor counted.
func TestReadHistoryDeletedDirectiveWithoutContent(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s, r := readerFor(t)
	s.put(readerCID, "h0", 963985, 10, historySpec(at.UnixMicro(), "Visit 0", "https://v0.example/"), nil)
	s.put(readerCID, "d", 150251, 100, pbMsg(150251), map[string]any{"Deleted": map[string]bool{"BOOL": true}})
	p := readOK(t, r, kindHistory, nil, nil, 1)
	if got := texts(p); len(got) != 1 || p.Hidden != 0 {
		t.Fatalf("emptied directive: %q hidden %d", got, p.Hidden)
	}
}

// R: in an account whose vault entry is marked sealed, a row without the
// magic could not be shown; a sealed row is shown.
func TestReadSealedAccountUnsealedRow(t *testing.T) {
	s, r := readerFor(t)
	key := bytes.Repeat([]byte{9}, dataKeySize)
	s.put(readerCID, "plain", 411028, 1, readingSpec("Plain", "https://plain.example/", 0), nil)
	s.put(readerCID, "sealed", 411028, 2, testSeal(key, readerCID, "sealed", nil, nil, readingSpec("Sealed", "https://sealed.example/", 0)), nil)
	p, err := r.readKind(context.Background(), kindReadingList, rowOpener{clientID: readerCID, key: key, sealed: true}, nil, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := texts(p); !reflect.DeepEqual(got, []string{"|Sealed|Unread"}) || p.Hidden != 1 {
		t.Fatalf("sealed account: %q hidden %d", got, p.Hidden)
	}
	// Before the entry is marked sealed, the plain row is read as it is.
	p = readOK(t, r, kindReadingList, key, nil, 1)
	if len(texts(p)) != 2 || p.Hidden != 0 {
		t.Fatalf("not yet sealed: %q hidden %d", texts(p), p.Hidden)
	}
}
