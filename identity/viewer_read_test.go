package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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
	p, err := r.readKind(context.Background(), k, key, readerCID, after, page, time.Now())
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

// R (check 14): device groups, closed tabs, the current navigation, a
// session without a header.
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
	if len(p.Groups) != 3 {
		t.Fatalf("groups: %+v", p.Groups)
	}
	want := []string{"Mac|A two|", "Mac|A one|", "Mac|B seven|", "Unnamed device|Orphan|"}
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
