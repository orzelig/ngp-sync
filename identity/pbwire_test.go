package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"reflect"
	"strings"
	"testing"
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

	h, err := decodeHistory(historyFixture)
	if err != nil || h != (historyFields{VisitTime: 13350000000000000, HasEntry: true, URL: "https://last.example/", Title: "Last"}) {
		t.Fatalf("history: %+v %v", h, err)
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
	if err != nil || !s.HasTab || s.Tab.TabID != 6 || s.Tab.CurrentIndex != 1 || len(s.Tab.Navigations) != 2 {
		t.Fatalf("session tab: %+v %v", s, err)
	}
	if nav, ok := s.Tab.current(); !ok || nav.Title != "Two" || nav.URL != "https://two.example/" {
		t.Fatalf("current navigation: %+v", nav)
	}
	s.Tab.CurrentIndex = 9
	if nav, _ := s.Tab.current(); nav.Title != "Two" {
		t.Fatal("an index out of range is not the last navigation")
	}
	s.Tab.CurrentIndex = -1
	if nav, _ := s.Tab.current(); nav.Title != "Two" {
		t.Fatal("a negative index is not the last navigation")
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
			_, _ = decodeHistory(p)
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
