package asm

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"os"
	"testing"
)

// signed.dll is a translation file of System.Text.Json (MIT licence, .NET
// Foundation). It holds no code and has both kinds of signature.
func sample(t testing.TB) []byte {
	b, err := os.ReadFile("../demo/signed.dll")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func read(b []byte) (Info, error) { return Read(bytes.NewReader(b), int64(len(b))) }

func security(b []byte) (entry, at int) {
	opt := int(binary.LittleEndian.Uint32(b[60:])) + 24
	entry = opt + 96 + 32
	if binary.LittleEndian.Uint16(b[opt:]) == 0x20b {
		entry += 16
	}
	return entry, int(binary.LittleEndian.Uint32(b[entry:]))
}

func TestSigned(t *testing.T) {
	i, err := read(sample(t))
	if err != nil || !i.Net || i.Authenticode != Valid || i.StrongName != Valid || i.Signer != ".NET" || i.SelfSigned || i.Name != "System.Text.Json.SourceGeneration.resources" || i.Unsigned() || i.Altered() {
		t.Fatalf("%+v %v", i, err)
	}
}

func TestAltered(t *testing.T) {
	b := sample(t)
	entry, at := security(b)
	// Someone edits the file.
	c := bytes.Clone(b)
	c[at-600] ^= 1
	if i, _ := read(c); i.Authenticode != Broken || !i.Altered() {
		t.Errorf("edited: %+v", i)
	}
	// Someone strips the signature first, so only the strong name is left.
	c = bytes.Clone(b[:at])
	copy(c[entry:], make([]byte, 8))
	if i, _ := read(c); i.Authenticode != None || i.StrongName != Valid || i.Unsigned() {
		t.Errorf("stripped: %+v", i)
	}
	c[at-600] ^= 1
	if i, _ := read(c); i.StrongName != Broken || !i.Altered() {
		t.Errorf("stripped and edited: %+v", i)
	}
	// Something is added behind the signature, or the signature is damaged.
	if i, _ := read(append(bytes.Clone(b), "extra data"...)); i.Authenticode != Broken {
		t.Errorf("appended: %+v", i)
	}
	c = bytes.Clone(b)
	c = c[:len(c)-200]
	if i, _ := read(c); i.Authenticode == Valid || i.Authenticode == None {
		t.Errorf("cut short: %+v", i)
	}
}

func TestNotPE(t *testing.T) {
	for _, s := range []string{"", "MZ", "hello", string(make([]byte, 500))} {
		if _, err := read([]byte(s)); err == nil {
			t.Errorf("%.10q was accepted", s)
		}
	}
}

// Files come from an attacker. Damage must never crash or stall the reader.
func TestRandomDamage(t *testing.T) {
	b, r := sample(t), rand.New(rand.NewPCG(1, 1))
	for range 5000 {
		c := bytes.Clone(b)
		for range 1 + r.IntN(4) {
			k := len(c)
			if r.IntN(2) == 0 {
				k = 1500 // mostly the headers
			}
			c[r.IntN(k)] = byte(r.IntN(256))
		}
		read(c)
	}
}
