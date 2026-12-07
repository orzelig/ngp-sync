package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// The test vector, copied from ngpseal/seal_test.go in
// gosync/0003-ngp-seal.patch (TestNGPUnitVector). go-sync and identity must
// both pass it: change one and both implementations change.
const (
	VectorKeyHex        = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	VectorNonceHex      = "a0a1a2a3a4a5a6a7a8a9aaab"
	VectorClientID      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	VectorID            = "ngp-vector-item-1"
	VectorName          = "NGP vector"
	VectorNonUniqueName = "NGP vector title"
	VectorSpecificsHex  = "c28810240a1668747470733a2f2f6e67702e6f6e652f766563746f721a0a4e475020766563746f72"
	VectorSealedHex     = "004e475301a0a1a2a3a4a5a6a7a8a9aaabe512326a15eb74da0111e8a11734878e50da3c73e6d8304ce86752ea1a69fd11f67c5197db56234e65b32ba66e0aad96297e693e07b36e1133440110e320a5c6d1dff1004259194e758c5c0c4b37f209128a2b51f2"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testSealWithNonce builds a sealed value as go-sync does. Identity has no
// seal function outside its tests.
func testSealWithNonce(key, nonce []byte, clientID, id string, name, nun *string, specifics []byte) []byte {
	env := []byte{0}
	if name != nil {
		env[0] |= sealFlagName
	}
	if nun != nil {
		env[0] |= sealFlagNonUniqueName
	}
	for _, s := range []*string{name, nun} {
		if s != nil {
			env = binary.AppendUvarint(env, uint64(len(*s)))
			env = append(env, *s...)
		}
	}
	env = append(env, specifics...)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	out := append(append([]byte{}, sealMagic...), nonce...)
	return aead.Seal(out, nonce, env, sealAAD(clientID, id))
}

// testSeal seals with a fresh nonce.
func testSeal(key []byte, clientID, id string, name, nun *string, specifics []byte) []byte {
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return testSealWithNonce(key, nonce, clientID, id, name, nun, specifics)
}

// S (check 9): the shared vector opens, seals to the same bytes, and every
// change to it fails.
func TestSealVector(t *testing.T) {
	key, nonce := mustHex(t, VectorKeyHex), mustHex(t, VectorNonceHex)
	name, nun := VectorName, VectorNonUniqueName
	sealed := testSealWithNonce(key, nonce, VectorClientID, VectorID, &name, &nun, mustHex(t, VectorSpecificsHex))
	if got := hex.EncodeToString(sealed); got != VectorSealedHex {
		t.Fatalf("sealed vector:\n got %s\nwant %s", got, VectorSealedHex)
	}
	sealed = mustHex(t, VectorSealedHex)
	if !isSealed(sealed) {
		t.Fatal("the vector has no magic")
	}
	o, err := openSealed(key, VectorClientID, VectorID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if o.Name == nil || *o.Name != VectorName || o.NonUniqueName == nil || *o.NonUniqueName != VectorNonUniqueName ||
		!bytes.Equal(o.Specifics, mustHex(t, VectorSpecificsHex)) {
		t.Fatalf("opened vector: %+v", o)
	}

	fails := func(what string, k []byte, clientID, id string, b []byte) {
		t.Helper()
		if _, err := openSealed(k, clientID, id, b); err != errSealOpen {
			t.Errorf("%s: opened", what)
		}
	}
	fails("changed ClientID", key, strings.Replace(VectorClientID, "0", "1", 1), VectorID, sealed)
	fails("changed ID", key, VectorClientID, VectorID+"x", sealed)
	fails("wrong key", bytes.Repeat([]byte{8}, dataKeySize), VectorClientID, VectorID, sealed)
	fails("short key", key[:16], VectorClientID, VectorID, sealed)
	for i := 1; i <= 20; i++ {
		b := bytes.Clone(sealed)
		b[len(b)-i] ^= 0x80
		fails("tail byte flipped", key, VectorClientID, VectorID, b)
	}
	fails("33 bytes", key, VectorClientID, VectorID, sealed[:33])
	fails("no magic", key, VectorClientID, VectorID, append([]byte{0x01}, sealed[1:]...))

	bad := func(env []byte) []byte {
		block, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(block)
		n := bytes.Repeat([]byte{1}, gcmNonceSize)
		out := append(append([]byte{}, sealMagic...), n...)
		return aead.Seal(out, n, env, sealAAD(VectorClientID, VectorID))
	}
	fails("flags 0x04", key, VectorClientID, VectorID, bad([]byte{0x04, 'x'}))
	fails("length past the end", key, VectorClientID, VectorID, bad([]byte{0x01, 0x09, 'a', 'b'}))
	if o, err := openSealed(key, VectorClientID, VectorID, bad([]byte{0x01, 0x02, 'a', 'b'})); err != nil || *o.Name != "ab" || o.Specifics != nil {
		t.Fatal("a well-formed hand-made envelope does not open")
	}
}

// Identity cannot write a sealed row: seal.go has no function that seals.
func TestSealGoOnlyOpens(t *testing.T) {
	src := readSource(t, "seal.go")
	for _, bad := range []string{".Seal(", "func seal(", "func Seal(", "func sealWith"} {
		if strings.Contains(src, bad) {
			t.Errorf("seal.go contains %q", bad)
		}
	}
}
