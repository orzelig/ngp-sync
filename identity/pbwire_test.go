package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// A test-only protobuf writer, to build fixtures field by field. Each fixture
// names the proto file and field numbers it uses (sync_pb at GO_SYNC_REF).

func pbTag(num uint64, typ int) []byte { return binary.AppendUvarint(nil, num<<3|uint64(typ)) }

func pbVar(num, v uint64) []byte { return binary.AppendUvarint(pbTag(num, wireVarint), v) }

func pbBytes(num uint64, b []byte) []byte {
	out := binary.AppendUvarint(pbTag(num, wireBytes), uint64(len(b)))
	return append(out, b...)
}

func pbStr(num uint64, s string) []byte { return pbBytes(num, []byte(s)) }

func pbMsg(num uint64, parts ...[]byte) []byte { return pbBytes(num, bytes.Join(parts, nil)) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// bookmark_specifics.proto: url 1, legacy_canonicalized_title 3, guid 10,
// full_title 11, parent_guid 14, type 15, unique_position 16
// (unique_position.proto: custom_compressed_v1 4). A fixed64 (field 7) and a
// fixed32 (field 8) the reader skips.
var bookmarkFixture = cat(
	pbStr(1, "https://a.example/"),
	pbStr(3, "Legacy"),
	[]byte{7<<3 | wireFixed64, 1, 2, 3, 4, 5, 6, 7, 8},
	[]byte{8<<3 | wireFixed32, 1, 2, 3, 4},
	pbStr(10, "guid-1"),
	pbStr(11, "Full title"),
	pbStr(14, "parent-1"),
	pbVar(15, 2),
	pbMsg(16, pbVar(1, 9), pbBytes(4, []byte{0x01, 0x7f})),
)

// history_specifics.proto: visit_time_windows_epoch_micros 1,
// redirect_entries 3 (RedirectEntry: url 2, title 3).
var historyFixture = cat(
	pbVar(1, 13350000000000000),
	pbMsg(3, pbStr(2, "https://first.example/"), pbStr(3, "First")),
	pbMsg(3, pbStr(2, "https://last.example/"), pbStr(3, "Last")),
)

// reading_list_specifics.proto: title 2, url 3, status 6.
var readingListFixture = cat(pbStr(1, "entry"), pbStr(2, "To read"), pbStr(3, "https://r.example/"), pbVar(6, 1))

// session_specifics.proto: SessionSpecifics session_tag 1, header 2, tab 3;
// SessionHeader window 2, client_name 3; SessionWindow tab 4 (one window
// packed, one not); SessionTab tab_id 1, current_navigation_index 4,
// navigation 7; TabNavigation virtual_url 2, title 4.
var sessionHeaderFixture = cat(
	pbStr(1, "session-a"),
	pbMsg(2,
		pbMsg(2, pbVar(1, 1), pbBytes(4, []byte{5, 6})),
		pbMsg(2, pbVar(4, 7)),
		pbStr(3, "Work Mac"),
	),
)

var sessionTabFixture = cat(
	pbStr(1, "session-a"),
	pbMsg(3,
		pbVar(1, 6),
		pbVar(4, 1),
		pbMsg(7, pbStr(2, "https://one.example/"), pbStr(4, "One")),
		pbMsg(7, pbStr(2, "https://two.example/"), pbStr(4, "Two")),
	),
)

// P (check 11): one fixture per decoder.
func TestWireDecoders(t *testing.T) {
	b, err := decodeBookmark(bookmarkFixture)
	if err != nil {
		t.Fatal(err)
	}
	want := bookmarkFields{URL: "https://a.example/", LegacyName: "Legacy", GUID: "guid-1", FullTitle: "Full title",
		ParentGUID: "parent-1", Type: 2, HasType: true, Position: []byte{0x01, 0x7f}}
	if !reflect.DeepEqual(b, want) || b.title() != "Full title" {
		t.Fatalf("bookmark: %+v", b)
	}

	h, err := decodeHistory(historyFixture, nil)
	if err != nil || !reflect.DeepEqual(h, historyFields{VisitTime: 13350000000000000, HasEntry: true, URL: "https://last.example/", Title: "Last",
		FinalURL: sha256.Sum256([]byte("https://last.example/"))}) {
		t.Fatalf("history: %+v %v", h, err)
	}
	// Every redirect entry's url is asked about, as the row holds it; the
	// latest end time of those that match is kept.
	var asked []string
	h, err = decodeHistory(historyFixture, func(u []byte) (int64, bool) {
		asked = append(asked, string(u))
		return map[string]int64{"https://first.example/": 7, "https://last.example/": 5}[string(u)], true
	})
	if err != nil || !reflect.DeepEqual(asked, []string{"https://first.example/", "https://last.example/"}) || !h.URLDeleted || h.URLDeletedUntil != 7 {
		t.Fatalf("history url match: %+v %q %v", h, asked, err)
	}

	r, err := decodeReadingList(readingListFixture)
	if err != nil || r != (readingListFields{Title: "To read", URL: "https://r.example/", Status: readingListRead}) {
		t.Fatalf("reading list: %+v %v", r, err)
	}

	s, err := decodeSession(sessionHeaderFixture)
	if err != nil || s.Tag != "session-a" || !s.HasHeader || s.HasTab || s.Header.ClientName != "Work Mac" ||
		!reflect.DeepEqual(s.Header.Tabs, []int32{5, 6, 7}) {
		t.Fatalf("session header: %+v %v", s, err)
	}
	s, err = decodeSession(sessionTabFixture)
	if err != nil || !s.HasTab || s.Tab.TabID != 6 {
		t.Fatalf("session tab: %+v %v", s, err)
	}
	if nav, ok := s.Tab.current(); !ok || nav.Title != "Two" || nav.URL != "https://two.example/" {
		t.Fatalf("current navigation: %+v", nav)
	}
	tabAt := func(index uint64) sessionTab {
		s, err := decodeSession(cat(pbStr(1, "s"), pbMsg(3, pbVar(1, 6), pbVar(4, index),
			pbMsg(7, pbStr(2, "https://one.example/"), pbStr(4, "One")),
			pbMsg(7, pbStr(2, "https://two.example/"), pbStr(4, "Two")),
			pbMsg(7, pbStr(2, "https://three.example/"), pbStr(4, "Three")))))
		if err != nil {
			t.Fatal(err)
		}
		return s.Tab
	}
	if nav, _ := tabAt(0).current(); nav.Title != "One" {
		t.Fatal("index 0 is not the first navigation")
	}
	if nav, _ := tabAt(9).current(); nav.Title != "Three" {
		t.Fatal("an index out of range is not the last navigation")
	}
	if nav, _ := tabAt(uint64(1<<64 - 1)).current(); nav.Title != "Three" { // -1 as an int32 varint
		t.Fatal("a negative index is not the last navigation")
	}
	if s, _ := decodeSession(cat(pbStr(1, "s"), pbMsg(3, pbVar(1, 6)))); s.Tab.HasNav {
		t.Fatal("a tab with no navigation has one")
	}

	// entity_specifics.proto: bookmark 32904, encrypted 1. The shared seal
	// vector's specifics are a bookmark with url and legacy title.
	inner, found, enc, err := entitySpecifics(mustHex(t, VectorSpecificsHex), kindBookmarks.dataType)
	if err != nil || !found || enc {
		t.Fatalf("vector specifics: %v %v %v", found, enc, err)
	}
	if b, err := decodeBookmark(inner); err != nil || b.URL != "https://ngp.one/vector" || b.title() != "NGP vector" {
		t.Fatalf("vector bookmark: %+v %v", b, err)
	}
	if _, found, enc, _ := entitySpecifics(cat(pbMsg(1, pbStr(2, "blob")), pbBytes(32904, bookmarkFixture)), 32904); !found || !enc {
		t.Fatal("encrypted not seen")
	}
	if _, found, enc, _ := entitySpecifics(cat(pbBytes(1, nil), pbBytes(32904, bookmarkFixture)), 32904); !found || enc {
		t.Fatal("an empty encrypted field counts as set")
	}
	if _, found, _, _ := entitySpecifics(pbBytes(45873, []byte("pw")), 32904); found {
		t.Fatal("another kind's field found")
	}
}

// P: every prefix of every fixture is a value or an error, never a panic;
// groups, long varints and lengths past the end are errors.
func TestWireNeverPanics(t *testing.T) {
	fixtures := [][]byte{bookmarkFixture, historyFixture, readingListFixture, sessionHeaderFixture, sessionTabFixture,
		pbBytes(32904, bookmarkFixture)}
	for _, f := range fixtures {
		for i := 0; i <= len(f); i++ {
			p := f[:i]
			_, _ = decodeBookmark(p)
			_, _ = decodeHistory(p, func([]byte) (int64, bool) { return 0, false })
			_, _ = decodeReadingList(p)
			_, _ = decodeSession(p)
			_, _, _, _ = entitySpecifics(p, 32904)
		}
	}
	bad := map[string][]byte{
		"group start":       {1<<3 | 3},
		"group end":         {1<<3 | 4},
		"wire type 6":       {1<<3 | 6},
		"field 0":           {0x00, 0x01},
		"varint over 10":    append([]byte{1 << 3}, bytes.Repeat([]byte{0xff}, 11)...),
		"length past end":   {1<<3 | 2, 5, 'a'},
		"truncated fixed64": {1<<3 | 1, 1, 2},
		"truncated fixed32": {1<<3 | 5, 1},
		"truncated tag":     {0x80},
		"string as varint":  pbVar(1, 3), // url = 1 is a string in BookmarkSpecifics
		"nested past end":   pbBytes(16, []byte{4<<3 | 2, 9}),
	}
	for name, b := range bad {
		if _, err := decodeBookmark(b); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGoModHasNoRequirements(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "require") {
			t.Fatalf("go.mod has a requirement: %q", line)
		}
	}
}

// P: what a decoder keeps is bounded and copied: strings are cut to their
// cap at a character boundary, a position is a copy that does not keep the
// row's bytes, a tab keeps one navigation, and a header's tab list and a
// directive's visit ids are capped.
func TestWireKeepsBounded(t *testing.T) {
	if s := keepText([]byte("abc"), 3); s != "abc" || textCut(s, 3) {
		t.Fatalf("short text: %q", s)
	}
	s := keepText([]byte(strings.Repeat("é", 10)), 5) // two bytes each: cut at 4
	if s != "éé"+textEllipsis || !textCut(s, 5) || !utf8.ValidString(s) {
		t.Fatalf("cut text: %q", s)
	}

	in := cat(pbStr(11, strings.Repeat("T", 3*viewMaxTitle)), pbStr(1, "https://x.example/"+strings.Repeat("u", viewMaxURL)),
		pbStr(10, strings.Repeat("g", viewMaxGUID+1)), pbMsg(16, pbBytes(4, bytes.Repeat([]byte{7}, 2*viewMaxPosition))))
	b, err := decodeBookmark(in)
	if err != nil {
		t.Fatal(err)
	}
	if !textCut(b.FullTitle, viewMaxTitle) || len(b.FullTitle) > viewMaxTitle+len(textEllipsis) ||
		!textCut(b.URL, viewMaxURL) || b.GUID != "" || len(b.Position) != viewMaxPosition {
		t.Fatalf("bookmark: title %d, url %d, guid %q, position %d", len(b.FullTitle), len(b.URL), b.GUID, len(b.Position))
	}
	b, _ = decodeBookmark(bookmarkFixture)
	fixture := bytes.Clone(bookmarkFixture)
	b2, _ := decodeBookmark(fixture)
	clear(fixture)
	if !bytes.Equal(b.Position, b2.Position) {
		t.Fatal("the position is a slice of the row's bytes")
	}

	navs := [][]byte{pbVar(1, 3), pbVar(4, 5000)}
	for i := range 10000 {
		navs = append(navs, pbMsg(7, pbStr(2, fmt.Sprintf("https://n%d.example/", i)), pbStr(4, fmt.Sprintf("N%d", i))))
	}
	sess, err := decodeSession(cat(pbStr(1, "s"), pbMsg(3, navs...)))
	if nav, ok := sess.Tab.current(); err != nil || !ok || nav.Title != "N5000" {
		t.Fatalf("tab of 10,000 navigations: %+v %v", nav, err)
	}

	packed := make([]byte, 0, 3*viewMaxHeaderTabs)
	for i := range 3 * viewMaxHeaderTabs {
		packed = binary.AppendUvarint(packed, uint64(i))
	}
	sess, err = decodeSession(cat(pbStr(1, "s"), pbMsg(2, pbMsg(2, pbBytes(4, packed)), pbMsg(2, pbVar(4, 1)))))
	if err != nil || len(sess.Header.Tabs) != viewMaxHeaderTabs {
		t.Fatalf("header tabs: %d %v", len(sess.Header.Tabs), err)
	}

	// A delete directive is kept whole: every visit id, and its URL uncut
	// (the view's budget bounds it instead, viewer_read.go readDeletes).
	ids := make([]byte, 0, 3*10000)
	for i := range 10000 {
		ids = binary.AppendUvarint(ids, uint64(i+1))
	}
	long := strings.Repeat("u", 3*viewMaxURL)
	d, err := decodeDeleteDirective(cat(pbMsg(1, pbBytes(1, ids)), pbMsg(3, pbStr(1, long))))
	if err != nil || len(d.GlobalIDs) != 10000 || d.GlobalIDs[9999] != 10000 || d.URL != long {
		t.Fatalf("directive kept whole: %d %d %v", len(d.GlobalIDs), len(d.URL), err)
	}
}

// P: history_delete_directive_specifics.proto, each directive kind.
func TestWireDeleteDirective(t *testing.T) {
	d, err := decodeDeleteDirective(cat(
		pbMsg(1, pbVar(1, 11), pbBytes(1, []byte{12, 13}), pbVar(2, 1), pbVar(3, 2)),
		pbMsg(2, pbVar(1, 100), pbVar(2, 200)),
		pbMsg(3, pbStr(1, "https://u.example/"), pbVar(2, 300)),
	))
	if err != nil || !reflect.DeepEqual(d.GlobalIDs, []int64{11, 12, 13}) || !d.GIDHasRange || d.GIDStart != 1 || d.GIDEnd != 2 ||
		!d.HasRange || d.RangeStart != 100 || d.RangeEnd != 200 ||
		!d.HasURL || d.URL != "https://u.example/" || !d.URLHasEnd || d.URLEnd != 300 {
		t.Fatalf("directive: %+v %v", d, err)
	}
	// GlobalIdDirective's start_time_usec 2 and end_time_usec 3: both or no range.
	if d, _ := decodeDeleteDirective(pbMsg(1, pbVar(1, 11), pbVar(3, 2))); d.GIDHasRange || len(d.GlobalIDs) != 1 {
		t.Fatalf("a global-ID range with one end: %+v", d)
	}
	if _, err := decodeDeleteDirective(pbMsg(1, pbStr(2, "x"))); err == nil {
		t.Fatal("a global-ID start time that is not a varint parsed")
	}
	// UrlDirective without end_time_usec.
	if d, _ := decodeDeleteDirective(pbMsg(3, pbStr(1, "https://u.example/"))); !d.HasURL || d.URLHasEnd {
		t.Fatalf("a URL directive with no end: %+v", d)
	}
	if d, _ := decodeDeleteDirective(pbMsg(2, pbVar(2, 200))); d.HasRange {
		t.Fatal("a range with one end")
	}
	if _, err := decodeDeleteDirective(pbMsg(2, pbStr(1, "x"))); err == nil {
		t.Fatal("a start time that is not a varint parsed")
	}
}
