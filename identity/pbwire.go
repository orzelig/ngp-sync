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
	"encoding/binary"
	"errors"
)

var errWire = errors.New("specifics do not parse")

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

func (f wireField) stringField() (string, error) {
	b, err := f.bytesField()
	return string(b), err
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
			out.URL, err = f.stringField()
		case 3:
			out.LegacyName, err = f.stringField()
		case 10:
			out.GUID, err = f.stringField()
		case 11:
			out.FullTitle, err = f.stringField()
		case 14:
			out.ParentGUID, err = f.stringField()
		case 15:
			out.Type, err = f.varintField()
			out.HasType = true
		case 16:
			var up []byte
			if up, err = f.bytesField(); err == nil {
				err = walkWire(up, func(p wireField) error {
					if p.num == 4 { // UniquePosition.custom_compressed_v1 (unique_position.proto)
						d, err := p.bytesField()
						out.Position = d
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
}

func decodeHistory(b []byte) (historyFields, error) {
	var out historyFields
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
			if err := walkWire(d, func(e wireField) error {
				var err error
				switch e.num {
				case 2: // RedirectEntry.url
					url, err = e.stringField()
				case 3: // RedirectEntry.title
					title, err = e.stringField()
				}
				return err
			}); err != nil {
				return err
			}
			out.HasEntry, out.URL, out.Title = true, url, title
		}
		return nil
	})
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
			out.Title, err = f.stringField()
		case 3:
			out.URL, err = f.stringField()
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
	Tabs       []int32 // every window's SessionWindow.tab = 4, in order
}

// sessionTab: tab_id = 1, current_navigation_index = 4, navigation = 7.
type sessionTab struct {
	TabID        int32
	CurrentIndex int32
	Navigations  []tabNavigation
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
			out.Tag, err = f.stringField()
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
				if w.typ == wireBytes {
					p := w.data
					for len(p) > 0 {
						v, n, err := readVarint(p)
						if err != nil {
							return err
						}
						h.Tabs = append(h.Tabs, int32(v))
						p = p[n:]
					}
					return nil
				}
				v, err := w.int32Field()
				h.Tabs = append(h.Tabs, v)
				return err
			})
		case 3: // SessionHeader.client_name
			s, err := f.stringField()
			h.ClientName = s
			return err
		}
		return nil
	})
}

func decodeSessionTab(b []byte, t *sessionTab) error {
	return walkWire(b, func(f wireField) error {
		var err error
		switch f.num {
		case 1: // SessionTab.tab_id
			t.TabID, err = f.int32Field()
		case 4: // SessionTab.current_navigation_index
			t.CurrentIndex, err = f.int32Field()
		case 7: // SessionTab.navigation (TabNavigation)
			var d []byte
			if d, err = f.bytesField(); err == nil {
				var n tabNavigation
				err = walkWire(d, func(nf wireField) error {
					var err error
					switch nf.num {
					case 2: // TabNavigation.virtual_url
						n.URL, err = nf.stringField()
					case 4: // TabNavigation.title
						n.Title, err = nf.stringField()
					}
					return err
				})
				t.Navigations = append(t.Navigations, n)
			}
		}
		return err
	})
}

// current is the navigation the tab shows: navigation[current_navigation_index],
// or the last one when the index is out of range. ok is false with none.
func (t sessionTab) current() (tabNavigation, bool) {
	if len(t.Navigations) == 0 {
		return tabNavigation{}, false
	}
	if t.CurrentIndex >= 0 && int(t.CurrentIndex) < len(t.Navigations) {
		return t.Navigations[t.CurrentIndex], true
	}
	return t.Navigations[len(t.Navigations)-1], true
}
