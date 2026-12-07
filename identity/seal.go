package main

// Opening sealed rows for the web viewer (#31, ADR 0013). The format is
// go-sync's (gosync/0003-ngp-seal.patch, ngpseal/seal.go; ADR 0010):
//
//	Specifics = 00 4E 47 53 01 | 12-byte nonce | AES-256-GCM(data key, envelope,
//	            aad "ngp-seal|v1|" + ClientID + "|" + ID)
//	envelope  = flags byte (bit 0 Name, bit 1 NonUniqueName)
//	            | each present name as uvarint length and bytes | specifics
//
// Identity is the format's second reader. It has no function that seals: only
// the tests build a sealed value. A change to the format (a v2) changes this
// file and the shared vector in identity/seal_test.go in the same pull
// request as go-sync's.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

const (
	sealFlagName          = 1 << 0
	sealFlagNonUniqueName = 1 << 1
	sealFlagsKnown        = sealFlagName | sealFlagNonUniqueName
)

// sealMinLen is the shortest sealed value: magic, nonce, tag and the flags byte.
var sealMinLen = len(sealMagic) + gcmNonceSize + gcmTagSize + 1

// errSealOpen is every failure to open a sealed value. It says nothing about why.
var errSealOpen = errors.New("sealed value does not open")

// isSealed reports whether specifics begins with the seal magic.
func isSealed(specifics []byte) bool { return bytes.HasPrefix(specifics, sealMagic) }

// openedRow is what a sealed value holds. Specifics is nil when the row had none.
type openedRow struct {
	Name          *string
	NonUniqueName *string
	Specifics     []byte
}

func sealAAD(clientID, id string) []byte {
	return []byte("ngp-seal|v1|" + clientID + "|" + id)
}

// openSealed checks the tag of a sealed value for the row (clientID, id), and
// only then reads its envelope. Any failure is errSealOpen.
func openSealed(key []byte, clientID, id string, sealed []byte) (openedRow, error) {
	if len(sealed) < sealMinLen || !isSealed(sealed) || len(key) != dataKeySize {
		return openedRow{}, errSealOpen
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return openedRow{}, errSealOpen
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return openedRow{}, errSealOpen
	}
	nonce := sealed[len(sealMagic) : len(sealMagic)+gcmNonceSize]
	plain, err := aead.Open(nil, nonce, sealed[len(sealMagic)+gcmNonceSize:], sealAAD(clientID, id))
	if err != nil {
		return openedRow{}, errSealOpen
	}
	o, ok := parseSealEnvelope(plain)
	if !ok {
		return openedRow{}, errSealOpen
	}
	return o, nil
}

func parseSealEnvelope(p []byte) (openedRow, bool) {
	if len(p) < 1 || p[0]&^sealFlagsKnown != 0 {
		return openedRow{}, false
	}
	flags, rest := p[0], p[1:]
	name := func() (*string, bool) {
		n, w := binary.Uvarint(rest)
		if w <= 0 || n > uint64(len(rest)-w) {
			return nil, false
		}
		s := string(rest[w : w+int(n)])
		rest = rest[w+int(n):]
		return &s, true
	}
	var o openedRow
	var ok bool
	if flags&sealFlagName != 0 {
		if o.Name, ok = name(); !ok {
			return openedRow{}, false
		}
	}
	if flags&sealFlagNonUniqueName != 0 {
		if o.NonUniqueName, ok = name(); !ok {
			return openedRow{}, false
		}
	}
	if len(rest) > 0 {
		o.Specifics = rest
	}
	return o, true
}
