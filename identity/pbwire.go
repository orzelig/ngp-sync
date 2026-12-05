package main

// A protobuf wire reader, standard library only, for the web viewer (#31,
// ADR 0013). It reads only the fields the viewer's pages show and skips the
// rest. Each field number is cited beside its use from go-sync's
// schema/protobuf/sync_pb/*.proto at GO_SYNC_REF (31ad41afd4d33e3fd7434b4cc54c17c2f2f6f9c0,
// .env.example), which follows Chromium's components/sync/protocol.
//
// The reader returns an error on a group, a truncated field, a varint over 10
// bytes, a field number of 0 or a length past the end, and never panics.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

var errWire = errors.New("specifics do not parse")

// What a decoder keeps of one row is bounded, whatever the row holds (go-sync
// takes items up to DynamoDB's 400 KB): a kept string is a copy of at most
// its cap, so it never pins the row's bytes, and a cut one ends in "…", which
// makes it longer than its cap (textCut). A bookmark's position, a session
// header's tab list has a cap of its own. A history delete directive is kept
// whole (its ids and URL), charged to the view's budget instead: a cut
// directive would hide less than the devices did.
const (
	viewMaxTitle      = 1024 // a title, folder name or device name, in bytes
	viewMaxURL        = 8192 // a URL, in bytes; a cut URL is never a link
	viewMaxGUID       = 128  // a bookmark's guid or parent_guid; a longer one is kept as ""
	viewMaxPosition   = 256  // a bookmark's custom_compressed_v1, in bytes
	viewMaxHeaderTabs = 2000 // tab ids kept from one session header
)

const textEllipsis = "…"

// keepText copies at most max bytes of b, cut at a UTF-8 boundary; a cut
// string ends in "…", so it is longer than max.
func keepText(b []byte, max int) string {
	if len(b) <= max {
		return string(b)
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return string(b[:cut]) + textEllipsis
}

// textCut reports whether s was cut by keepText with this max.
func textCut(s string, max int) bool { return len(s) > max }

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

// wireField is one field as read: its number and wire type, the value of a
// varint, or the bytes of a length-delimited field (a slice of the input).
type wireField struct {
	num    uint64
	typ    int
	varint uint64
	data   []byte
}

// readVarint reads one varint of at most 10 bytes.
func readVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, errWire // truncated (0) or over 64 bits / 10 bytes (< 0)
	}
	return v, n, nil
}

// walkWire calls fn for each field of the message b, in order.
func walkWire(b []byte, fn func(f wireField) error) error {
	for len(b) > 0 {
		tag, n, err := readVarint(b)
		if err != nil {
			return err
		}
		b = b[n:]
		f := wireField{num: tag >> 3, typ: int(tag & 7)}
		if f.num == 0 {
			return errWire
		}
		switch f.typ {
		case wireVarint:
			v, n, err := readVarint(b)
			if err != nil {
				return err
			}
			f.varint, b = v, b[n:]
		case wireFixed64:
			if len(b) < 8 {
				return errWire
			}
			f.data, b = b[:8], b[8:]
		case wireFixed32:
			if len(b) < 4 {
				return errWire
			}
			f.data, b = b[:4], b[4:]
		case wireBytes:
			l, n, err := readVarint(b)
			if err != nil {
				return err
			}
			b = b[n:]
			if l > uint64(len(b)) {
				return errWire
			}
			f.data, b = b[:l], b[l:]
		default: // 3 and 4 are groups, 6 and 7 do not exist
			return errWire
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

// bytesField and varintField check a field's wire type before its value is
// used: a field with the right number and the wrong type does not parse.
func (f wireField) bytesField() ([]byte, error) {
	if f.typ != wireBytes {
		return nil, errWire
	}
	return f.data, nil
}

func (f wireField) varintField() (uint64, error) {
	if f.typ != wireVarint {
		return 0, errWire
	}
	return f.varint, nil
}

// textField is a string field as the viewer keeps it: a copy of at most max
// bytes (keepText).
func (f wireField) textField(max int) (string, error) {
	b, err := f.bytesField()
	if err != nil {
		return "", err
	}
	return keepText(b, max), nil
}

// guidField is a guid as the viewer keeps it. One over viewMaxGUID is no guid
// Chromium makes, and is kept as "".
func (f wireField) guidField() (string, error) {
	b, err := f.bytesField()
	if err != nil || len(b) > viewMaxGUID {
		return "", err
	}
	return string(b), nil
}

// repeatedVarints calls fn for each value of a repeated varint field, packed
// (one length-delimited field) or not.
func (f wireField) repeatedVarints(fn func(uint64)) error {
	if f.typ == wireBytes {
		p := f.data
		for len(p) > 0 {
			v, n, err := readVarint(p)
			if err != nil {
				return err
			}
			fn(v)
			p = p[n:]
		}
		return nil
	}
	v, err := f.varintField()
	if err == nil {
		fn(v)
	}
	return err
}

// int32 fields are varints; a negative one is sign-extended to 64 bits.
func (f wireField) int32Field() (int32, error) {
	v, err := f.varintField()
	return int32(v), err
}

// entitySpecifics reads the top-level EntitySpecifics
// (entity_specifics.proto): whether `encrypted` (field 1, EncryptedData) is
// set and not empty, and the bytes of the field numbered dataType (bookmark
// 32904, session 50119, reading_list 411028, history 963985).
func entitySpecifics(b []byte, dataType uint64) (kind []byte, found, encrypted bool, err error) {
	err = walkWire(b, func(f wireField) error {
		switch f.num {
		case 1: // EntitySpecifics.encrypted
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			if len(d) > 0 {
				encrypted = true
			}
		case dataType:
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			kind, found = d, true
		}
		return nil
	})
	if err != nil {
		return nil, false, false, err
	}
	return kind, found, encrypted, nil
}

// bookmarkFields is what the viewer reads of a BookmarkSpecifics
// (bookmark_specifics.proto).
type bookmarkFields struct {
	URL        string // url = 1
	LegacyName string // legacy_canonicalized_title = 3
	GUID       string // guid = 10
	FullTitle  string // full_title = 11
	ParentGUID string // parent_guid = 14
	Type       uint64 // type = 15: UNSPECIFIED 0, URL 1, FOLDER 2
	HasType    bool
	Position   []byte // unique_position = 16, UniquePosition.custom_compressed_v1 = 4
}

const bookmarkTypeFolder = 2 // BookmarkSpecifics.Type.FOLDER

func (b bookmarkFields) title() string {
	if b.FullTitle != "" {
		return b.FullTitle
	}
	return b.LegacyName
}

func decodeBookmark(b []byte) (bookmarkFields, error) {
	var out bookmarkFields
	err := walkWire(b, func(f wireField) error {
		var err error
		switch f.num {
		case 1:
			out.URL, err = f.textField(viewMaxURL)
		case 3:
			out.LegacyName, err = f.textField(viewMaxTitle)
		case 10:
			out.GUID, err = f.guidField()
		case 11:
			out.FullTitle, err = f.textField(viewMaxTitle)
		case 14:
			out.ParentGUID, err = f.guidField()
		case 15:
			out.Type, err = f.varintField()
			out.HasType = true
		case 16:
			var up []byte
			if up, err = f.bytesField(); err == nil {
				err = walkWire(up, func(p wireField) error {
					if p.num == 4 { // UniquePosition.custom_compressed_v1 (unique_position.proto)
						d, err := p.bytesField()
						// A copy, so the row's bytes are not kept alive.
						out.Position = append([]byte(nil), d[:min(len(d), viewMaxPosition)]...)
						return err
					}
					return nil
				})
			}
		}
		return err
	})
	return out, err
}

// historyFields is what the viewer reads of a HistorySpecifics
// (history_specifics.proto).
type historyFields struct {
	VisitTime int64  // visit_time_windows_epoch_micros = 1
	HasEntry  bool   // at least one redirect_entries = 3
	URL       string // the last redirect entry's url = 2
	Title     string // the last redirect entry's title = 3
	// URLDeleted is set when a URL delete directive names one of the row's
	// redirect entries' urls, whole and uncut; URLDeletedUntil is then the
	// latest end time of those directives (Unix microseconds, inclusive).
	URLDeleted      bool
	URLDeletedUntil int64
	// FinalURL is the SHA-256 of the last redirect entry's url, whole and
	// uncut: the URL of the row's visible visit, which a global-ID delete
	// directive matches on (viewer_read.go, historyDeletes).
	FinalURL [sha256.Size]byte
}

// decodeHistory reads a HistorySpecifics. urlEnd, when not nil, is asked
// about every redirect entry's url as the row holds it, however many entries
// and however long the url, and answers the latest end time of the URL delete
// directives naming it; nothing of the urls is kept but the last entry's.
func decodeHistory(b []byte, urlEnd func(url []byte) (int64, bool)) (historyFields, error) {
	var out historyFields
	var finalRaw []byte
	err := walkWire(b, func(f wireField) error {
		switch f.num {
		case 1:
			v, err := f.varintField()
			out.VisitTime = int64(v)
			return err
		case 3: // HistorySpecifics.redirect_entries (RedirectEntry)
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			var url, title string
			var raw []byte
			if err := walkWire(d, func(e wireField) error {
				switch e.num {
				case 2: // RedirectEntry.url
					var err error
					raw, err = e.bytesField()
					if err != nil {
						return err
					}
					url = keepText(raw, viewMaxURL)
					if urlEnd != nil {
						if end, ok := urlEnd(raw); ok && (!out.URLDeleted || end > out.URLDeletedUntil) {
							out.URLDeleted, out.URLDeletedUntil = true, end
						}
					}
				case 3: // RedirectEntry.title
					var err error
					title, err = e.textField(viewMaxTitle)
					return err
				}
				return nil
			}); err != nil {
				return err
			}
			out.HasEntry, out.URL, out.Title = true, url, title
			finalRaw = raw
		}
		return nil
	})
	if out.HasEntry {
		out.FinalURL = sha256.Sum256(finalRaw)
	}
	return out, err
}

// readingListFields is what the viewer reads of a ReadingListSpecifics
// (reading_list_specifics.proto).
type readingListFields struct {
	Title  string // title = 2
	URL    string // url = 3
	Status uint64 // status = 6: UNREAD 0, READ 1, UNSEEN 2
}

const readingListRead = 1 // ReadingListSpecifics.ReadingListEntryStatus.READ

func decodeReadingList(b []byte) (readingListFields, error) {
	var out readingListFields
	err := walkWire(b, func(f wireField) error {
		var err error
		switch f.num {
		case 2:
			out.Title, err = f.textField(viewMaxTitle)
		case 3:
			out.URL, err = f.textField(viewMaxURL)
		case 6:
			out.Status, err = f.varintField()
		}
		return err
	})
	return out, err
}

// sessionFields is what the viewer reads of a SessionSpecifics
// (session_specifics.proto): session_tag = 1, header = 2, tab = 3.
type sessionFields struct {
	Tag       string
	HasHeader bool
	Header    sessionHeader
	HasTab    bool
	Tab       sessionTab
}

// sessionHeader: window = 2 (SessionWindow), client_name = 3.
type sessionHeader struct {
	ClientName string
	Tabs       []int32 // every window's SessionWindow.tab = 4, in order; the first viewMaxHeaderTabs
}

// sessionTab: tab_id = 1, current_navigation_index = 4, navigation = 7. Only
// the navigation the tab shows is kept.
type sessionTab struct {
	TabID  int32
	Nav    tabNavigation
	HasNav bool
}

// tabNavigation: virtual_url = 2, title = 4 (TabNavigation).
type tabNavigation struct {
	URL   string
	Title string
}

func decodeSession(b []byte) (sessionFields, error) {
	var out sessionFields
	err := walkWire(b, func(f wireField) error {
		var err error
		switch f.num {
		case 1:
			out.Tag, err = f.textField(viewMaxTitle)
		case 2:
			var d []byte
			if d, err = f.bytesField(); err == nil {
				out.HasHeader = true
				err = decodeSessionHeader(d, &out.Header)
			}
		case 3:
			var d []byte
			if d, err = f.bytesField(); err == nil {
				out.HasTab = true
				err = decodeSessionTab(d, &out.Tab)
			}
		}
		return err
	})
	return out, err
}

func decodeSessionHeader(b []byte, h *sessionHeader) error {
	return walkWire(b, func(f wireField) error {
		switch f.num {
		case 2: // SessionHeader.window
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			return walkWire(d, func(w wireField) error {
				if w.num != 4 { // SessionWindow.tab, repeated int32, packed or not
					return nil
				}
				return w.repeatedVarints(func(v uint64) {
					if len(h.Tabs) < viewMaxHeaderTabs {
						h.Tabs = append(h.Tabs, int32(v))
					}
				})
			})
		case 3: // SessionHeader.client_name
			s, err := f.textField(viewMaxTitle)
			h.ClientName = s
			return err
		}
		return nil
	})
}

// decodeSessionTab keeps only the navigation the tab shows:
// navigation[current_navigation_index], or the last one when the index is out
// of range. A first pass finds the index and counts the navigations; a second
// decodes that one navigation, so a tab with many navigations keeps one.
func decodeSessionTab(b []byte, t *sessionTab) error {
	var current int32
	navs := 0
	err := walkWire(b, func(f wireField) error {
		var err error
		switch f.num {
		case 1: // SessionTab.tab_id
			t.TabID, err = f.int32Field()
		case 4: // SessionTab.current_navigation_index
			current, err = f.int32Field()
		case 7: // SessionTab.navigation (TabNavigation)
			_, err = f.bytesField()
			navs++
		}
		return err
	})
	if err != nil || navs == 0 {
		return err
	}
	want := navs - 1
	if current >= 0 && int(current) < navs {
		want = int(current)
	}
	i := -1
	return walkWire(b, func(f wireField) error {
		if f.num != 7 {
			return nil
		}
		if i++; i != want {
			return nil
		}
		t.HasNav = true
		return walkWire(f.data, func(nf wireField) error {
			var err error
			switch nf.num {
			case 2: // TabNavigation.virtual_url
				t.Nav.URL, err = nf.textField(viewMaxURL)
			case 4: // TabNavigation.title
				t.Nav.Title, err = nf.textField(viewMaxTitle)
			}
			return err
		})
	})
}

// current is the navigation the tab shows; ok is false with none.
func (t sessionTab) current() (tabNavigation, bool) {
	return t.Nav, t.HasNav
}

// deleteDirective is what the viewer reads of a HistoryDeleteDirectiveSpecifics
// (history_delete_directive_specifics.proto; EntitySpecifics field 150251),
// only to leave out of the history page what the account's devices deleted
// (viewer_read.go, historyDeletes). Nothing of it is shown.
//
//	global_id_directive = 1 (GlobalIdDirective): global_id = 1, repeated
//	  int64, each a visit's time in microseconds since 1601, which is a
//	  HistorySpecifics' visit_time_windows_epoch_micros; start_time_usec = 2
//	  and end_time_usec = 3, microseconds since the Unix epoch, both inclusive
//	time_range_directive = 2 (TimeRangeDirective): start_time_usec = 1 and
//	  end_time_usec = 2, microseconds since the Unix epoch, both inclusive
//	  (app_id = 3 is not read: applying a range to every app only hides more)
//	url_directive = 3 (UrlDirective): url = 1, and end_time_usec = 2,
//	  microseconds since the Unix epoch, inclusive (app_id = 3 is not read)
type deleteDirective struct {
	GlobalIDs        []int64 // every one
	GIDHasRange      bool    // the global-ID directive's start and end are both set
	GIDStart, GIDEnd int64   // Unix microseconds, inclusive

	HasRange             bool  // both ends set: Chromium ignores a range without both
	RangeStart, RangeEnd int64 // Unix microseconds, inclusive

	HasURL    bool
	URL       string
	URLHasEnd bool
	URLEnd    int64 // Unix microseconds, inclusive
}

func decodeDeleteDirective(b []byte) (deleteDirective, error) {
	var out deleteDirective
	err := walkWire(b, func(f wireField) error {
		switch f.num {
		case 1: // HistoryDeleteDirectiveSpecifics.global_id_directive
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			var hasStart, hasEnd bool
			err = walkWire(d, func(g wireField) error {
				var v uint64
				var err error
				switch g.num {
				case 1: // GlobalIdDirective.global_id, packed or not
					return g.repeatedVarints(func(v uint64) {
						out.GlobalIDs = append(out.GlobalIDs, int64(v))
					})
				case 2: // GlobalIdDirective.start_time_usec
					v, err = g.varintField()
					out.GIDStart, hasStart = int64(v), true
				case 3: // GlobalIdDirective.end_time_usec
					v, err = g.varintField()
					out.GIDEnd, hasEnd = int64(v), true
				}
				return err
			})
			out.GIDHasRange = hasStart && hasEnd
			return err
		case 2: // HistoryDeleteDirectiveSpecifics.time_range_directive
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			var hasStart, hasEnd bool
			err = walkWire(d, func(r wireField) error {
				var v uint64
				var err error
				switch r.num {
				case 1: // TimeRangeDirective.start_time_usec
					v, err = r.varintField()
					out.RangeStart, hasStart = int64(v), true
				case 2: // TimeRangeDirective.end_time_usec
					v, err = r.varintField()
					out.RangeEnd, hasEnd = int64(v), true
				}
				return err
			})
			out.HasRange = hasStart && hasEnd
			return err
		case 3: // HistoryDeleteDirectiveSpecifics.url_directive
			d, err := f.bytesField()
			if err != nil {
				return err
			}
			return walkWire(d, func(u wireField) error {
				var v uint64
				var err error
				switch u.num {
				case 1: // UrlDirective.url, kept whole: it is matched, never shown
					var raw []byte
					raw, err = u.bytesField()
					out.URL, out.HasURL = string(raw), true
				case 2: // UrlDirective.end_time_usec
					v, err = u.varintField()
					out.URLEnd, out.URLHasEnd = int64(v), true
				}
				return err
			})
		}
		return nil
	})
	return out, err
}
