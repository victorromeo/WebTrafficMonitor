// Package asm reads Windows program files, .NET assemblies above all, and
// checks their signatures. It works on any system and never runs the file.
package asm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
)

// The states of a signature.
const (
	None    = "none"
	Valid   = "valid"   // matches the file; says nothing about trusting the signer
	Broken  = "broken"  // the file was altered after it was signed
	Delayed = "delayed" // has the key of a strong name, but was never signed with it
	Unknown = "unknown" // signed in a way this program cannot check
)

// Info is what a file says about itself.
type Info struct {
	Net          bool   `json:"net"` // a .NET assembly, not a native program
	Name         string `json:"name,omitempty"`
	Version      string `json:"version,omitempty"`
	Authenticode string `json:"authenticode"`
	Signer       string `json:"signer,omitempty"`
	SelfSigned   bool   `json:"selfSigned,omitempty"`
	Issuer       string `json:"issuer,omitempty"` // who gave the signer its certificate
	StrongName   string `json:"strongName"`
}

// Unsigned reports a file with neither kind of signature.
func (i *Info) Unsigned() bool {
	return i.Authenticode == None && (i.StrongName == None || i.StrongName == Delayed)
}

// Altered reports a file that no longer matches a signature it carries.
func (i *Info) Altered() bool {
	return i.Authenticode == Broken || i.StrongName == Broken && i.Authenticode != Valid
}

// ErrNotPE means the file is not a Windows program file at all.
var ErrNotPE = errors.New("not a Windows program file")

type image struct {
	r        io.ReaderAt
	size     int64
	f        *pe.File
	dirs     []pe.DataDirectory
	checksum int64 // file offset of the checksum field
	secEntry int64 // and of the security directory entry
	headers  int64
	issuer   string
}

// Read inspects a file. Damaged files give an error, never a panic.
func Read(r io.ReaderAt, size int64) (info Info, err error) {
	defer func() {
		if x := recover(); x != nil {
			err = errors.New("the file is damaged")
		}
	}()
	var mz [64]byte
	if _, err := r.ReadAt(mz[:], 0); err != nil || mz[0] != 'M' || mz[1] != 'Z' {
		return info, ErrNotPE
	}
	f, err := pe.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return info, fmt.Errorf("the file is damaged: %w", err)
	}
	if len(f.Sections) > 96 { // the limit of Windows itself
		return info, errors.New("the file is damaged")
	}
	im := &image{r: r, size: size, f: f}
	opt := int64(binary.LittleEndian.Uint32(mz[60:])) + 24
	im.checksum = opt + 64
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		im.dirs, im.secEntry, im.headers = h.DataDirectory[:min(h.NumberOfRvaAndSizes, 16)], opt+96+32, int64(h.SizeOfHeaders)
	case *pe.OptionalHeader64:
		im.dirs, im.secEntry, im.headers = h.DataDirectory[:min(h.NumberOfRvaAndSizes, 16)], opt+112+32, int64(h.SizeOfHeaders)
	default:
		return info, ErrNotPE
	}
	info.Authenticode, info.StrongName = None, None
	im.authenticode(&info)
	if len(im.dirs) > 14 && im.dirs[14].VirtualAddress != 0 {
		info.Net = true
		im.dotnet(&info)
	}
	return info, nil
}

func (im *image) bytes(off, n int64) []byte {
	if off < 0 || n < 0 || n > 64<<20 || off+n > im.size {
		panic("out of range")
	}
	b := make([]byte, n)
	if _, err := im.r.ReadAt(b, off); err != nil && err != io.EOF {
		panic(err)
	}
	return b
}

// offset turns a memory address into a place in the file.
func (im *image) offset(rva uint32) int64 {
	for _, s := range im.f.Sections {
		if rva >= s.VirtualAddress && rva-s.VirtualAddress < max(s.VirtualSize, s.Size) {
			return int64(s.Offset) + int64(rva-s.VirtualAddress)
		}
	}
	panic("address outside the file")
}

type skip struct{ at, n int64 }

// digest hashes parts of the file, leaving out some places or reading them
// as zeros.
func (im *image) digest(h crypto.Hash, from, to int64, out, zero []skip) []byte {
	x := h.New()
	im.feed(x, from, to, out, zero)
	return x.Sum(nil)
}

func (im *image) feed(w io.Writer, from, to int64, out, zero []skip) {
	type cut struct {
		skip
		zero bool
	}
	var cuts []cut
	for _, s := range out {
		cuts = append(cuts, cut{s, false})
	}
	for _, s := range zero {
		cuts = append(cuts, cut{s, true})
	}
	slices.SortFunc(cuts, func(a, b cut) int { return int(a.at - b.at) })
	at := from
	for _, c := range cuts {
		if c.at+c.n <= at || c.at >= to {
			continue
		}
		if c.at < at {
			panic("overlapping parts")
		}
		io.Copy(w, io.NewSectionReader(im.r, at, c.at-at))
		if c.zero {
			w.Write(make([]byte, c.n))
		}
		at = c.at + c.n
	}
	if at < to {
		io.Copy(w, io.NewSectionReader(im.r, at, to-at))
	}
}

// ---- Authenticode ----

var hashes = map[string]crypto.Hash{"1.3.14.3.2.26": crypto.SHA1, "2.16.840.1.101.3.4.2.1": crypto.SHA256, "2.16.840.1.101.3.4.2.2": crypto.SHA384, "2.16.840.1.101.3.4.2.3": crypto.SHA512}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type signedData struct {
	Version int
	Digests asn1.RawValue
	Content contentInfo
	Certs   asn1.RawValue `asn1:"optional,tag:0"`
	CRLs    asn1.RawValue `asn1:"optional,tag:1"`
	Signers []signerInfo  `asn1:"set"`
}

type signerInfo struct {
	Version int
	Issuer  struct {
		Name   asn1.RawValue
		Serial *big.Int
	}
	Digest    pkix.AlgorithmIdentifier
	Attrs     asn1.RawValue `asn1:"optional,tag:0"`
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
	Unsigned  asn1.RawValue `asn1:"optional,tag:1"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type indirect struct {
	Data   asn1.RawValue
	Digest struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
}

func (im *image) authenticode(info *Info) {
	if len(im.dirs) <= 4 || im.dirs[4].Size == 0 {
		return
	}
	at, n := int64(im.dirs[4].VirtualAddress), int64(im.dirs[4].Size)
	info.Authenticode = Broken // until everything below holds
	if at+n > im.size || n < 16 || n > 32<<20 {
		return
	}
	b := im.bytes(at, n)
	l := int64(binary.LittleEndian.Uint32(b))
	if l < 8 || l > n {
		return
	}
	if binary.LittleEndian.Uint16(b[6:]) != 2 {
		info.Authenticode = Unknown
		return
	}
	state, who, self := im.checkPKCS7(b[8:l], skip{at, n})
	info.Authenticode, info.Signer, info.SelfSigned, info.Issuer = state, who, self, im.issuer
}

func (im *image) checkPKCS7(b []byte, table skip) (state, signer string, self bool) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(b, &ci); err != nil {
		return Broken, "", false
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(sd.Signers) == 0 {
		return Unknown, "", false
	}
	si := sd.Signers[0]
	var cert *x509.Certificate
	for rest := sd.Certs.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			break
		}
		if c, err := x509.ParseCertificate(raw.FullBytes); err == nil && c.SerialNumber.Cmp(si.Issuer.Serial) == 0 && bytes.Equal(c.RawIssuer, si.Issuer.Name.FullBytes) {
			cert = c
		}
	}
	if cert != nil {
		if signer = cert.Subject.CommonName; signer == "" && len(cert.Subject.Organization) > 0 {
			signer = cert.Subject.Organization[0]
		}
		self = bytes.Equal(cert.RawIssuer, cert.RawSubject)
		if im.issuer = cert.Issuer.CommonName; im.issuer == "" && len(cert.Issuer.Organization) > 0 {
			im.issuer = cert.Issuer.Organization[0]
		}
	}
	// 1. The signed content holds the hash of this file.
	var id indirect
	if _, err := asn1.Unmarshal(sd.Content.Content.Bytes, &id); err != nil {
		return Unknown, signer, self
	}
	h := hashes[id.Digest.Algorithm.Algorithm.String()]
	if h == 0 {
		return Unknown, signer, self
	}
	if !bytes.Equal(im.digest(h, 0, im.size, []skip{{im.checksum, 4}, {im.secEntry, 8}, table}, nil), id.Digest.Digest) {
		return Broken, signer, self
	}
	// 2. The signed attributes hold the hash of that content.
	sh := hashes[si.Digest.Algorithm.String()]
	if sh == 0 || cert == nil || len(si.Attrs.Bytes) == 0 {
		return Unknown, signer, self
	}
	var inner asn1.RawValue
	if _, err := asn1.Unmarshal(sd.Content.Content.Bytes, &inner); err != nil {
		return Unknown, signer, self
	}
	x := sh.New()
	x.Write(inner.Bytes)
	match := false
	for rest := si.Attrs.Bytes; len(rest) > 0; {
		var a attribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			break
		}
		if a.Type.String() == "1.2.840.113549.1.9.4" {
			var d []byte
			asn1.Unmarshal(a.Values.Bytes, &d)
			match = bytes.Equal(d, x.Sum(nil))
		}
	}
	if !match {
		return Broken, signer, self
	}
	// 3. The certificate's key signed those attributes.
	set := slices.Clone(si.Attrs.FullBytes)
	set[0] = 0x31
	y := sh.New()
	y.Write(set)
	sum := y.Sum(nil)
	ok := false
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if si.Algorithm.Algorithm.String() == "1.2.840.113549.1.1.10" { // RSA-PSS
			ok = rsa.VerifyPSS(k, sh, sum, si.Signature, nil) == nil
		} else {
			ok = rsa.VerifyPKCS1v15(k, sh, sum, si.Signature) == nil
		}
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, sum, si.Signature)
	default:
		return Unknown, signer, self
	}
	if !ok {
		return Broken, signer, self
	}
	return Valid, signer, self
}

// ---- .NET: name, version and strong name (ECMA-335, partition II) ----

func (im *image) dotnet(info *Info) {
	le := binary.LittleEndian
	cli := im.bytes(im.offset(im.dirs[14].VirtualAddress), 72)
	flags := le.Uint32(cli[16:])
	md := im.bytes(im.offset(le.Uint32(cli[8:])), int64(le.Uint32(cli[12:])))
	key, hash := metadata(md, info)
	at, n := le.Uint32(cli[32:]), le.Uint32(cli[36:])
	if len(key) == 0 {
		return
	}
	info.StrongName = Delayed
	if at == 0 || n == 0 || flags&8 == 0 {
		return
	}
	off := im.offset(at)
	sig := im.bytes(off, int64(n))
	if len(bytes.Trim(sig, "\x00")) == 0 {
		return // "public signed": reserved, but never filled in
	}
	info.StrongName = im.strongName(key, hash, sig, off)
	if info.StrongName == Broken && bytes.Contains(md, []byte("AssemblySignatureKeyAttribute")) {
		info.StrongName = Unknown // signed with a second key
	}
}

func (im *image) strongName(key []byte, hash uint32, sig []byte, off int64) string {
	le := binary.LittleEndian
	if len(key) < 12+20 || string(key[20:24]) != "RSA1" {
		return Unknown // the 16-byte placeholder key of the runtime itself
	}
	bits := int(le.Uint32(key[24:]))
	if bits%8 != 0 || bits > 16384 || len(key) < 32+bits/8 || len(sig) != bits/8 {
		return Unknown
	}
	if a := le.Uint32(key[4:]); a != 0 {
		hash = a
	}
	h := map[uint32]crypto.Hash{0x8004: crypto.SHA1, 0x800c: crypto.SHA256, 0x800d: crypto.SHA384, 0x800e: crypto.SHA512}[hash]
	if h == 0 {
		return Unknown
	}
	rev := func(b []byte) []byte { c := slices.Clone(b); slices.Reverse(c); return c }
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(rev(key[32 : 32+bits/8])), E: int(le.Uint32(key[28:]))}
	x := h.New()
	// The headers without padding, then every section without the signature.
	end := im.secEntry - 32 + int64(len(im.dirs))*8 + int64(len(im.f.Sections))*40
	im.feed(x, 0, end, nil, []skip{{im.checksum, 4}, {im.secEntry, 8}})
	for _, s := range im.f.Sections {
		im.feed(x, int64(s.Offset), int64(s.Offset)+int64(s.Size), []skip{{off, int64(len(sig))}}, nil)
	}
	switch err := rsa.VerifyPKCS1v15(pub, h, x.Sum(nil), rev(sig)); {
	case err == nil:
		return Valid
	case bits < 1024:
		return Unknown
	}
	return Broken
}

// Column kinds of metadata tables: fixed sizes, heaps, table indexes and
// coded indexes.
type col struct {
	fixed  int
	heap   byte  // 's', 'g' or 'b'
	tables []int // one: an index; more: a coded index
	tag    int   // bits of the tag
}

func fx(n int) col             { return col{fixed: n} }
func hp(c byte) col            { return col{heap: c} }
func tb(t int) col             { return col{tables: []int{t}} }
func cd(tag int, t ...int) col { return col{tables: t, tag: tag} }

// The tables that can come before the Assembly table (0x20).
var schema = map[int][]col{
	0x00: {fx(2), hp('s'), hp('g'), hp('g'), hp('g')},
	0x01: {cd(2, 0x00, 0x1a, 0x23, 0x01), hp('s'), hp('s')},
	0x02: {fx(4), hp('s'), hp('s'), cd(2, 0x02, 0x01, 0x1b), tb(0x04), tb(0x06)},
	0x03: {tb(0x04)},
	0x04: {fx(2), hp('s'), hp('b')},
	0x05: {tb(0x06)},
	0x06: {fx(4), fx(2), fx(2), hp('s'), hp('b'), tb(0x08)},
	0x07: {tb(0x08)},
	0x08: {fx(2), fx(2), hp('s')},
	0x09: {tb(0x02), cd(2, 0x02, 0x01, 0x1b)},
	0x0a: {cd(3, 0x02, 0x01, 0x1a, 0x06, 0x1b), hp('s'), hp('b')},
	0x0b: {fx(2), cd(2, 0x04, 0x08, 0x17), hp('b')},
	0x0c: {cd(5, 0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b), cd(3, 0x06, 0x0a), hp('b')},
	0x0d: {cd(1, 0x04, 0x08), hp('b')},
	0x0e: {fx(2), cd(2, 0x02, 0x06, 0x20), hp('b')},
	0x0f: {fx(2), fx(4), tb(0x02)},
	0x10: {fx(4), tb(0x04)},
	0x11: {hp('b')},
	0x12: {tb(0x02), tb(0x14)},
	0x13: {tb(0x14)},
	0x14: {fx(2), hp('s'), cd(2, 0x02, 0x01, 0x1b)},
	0x15: {tb(0x02), tb(0x17)},
	0x16: {tb(0x17)},
	0x17: {fx(2), hp('s'), hp('b')},
	0x18: {fx(2), tb(0x06), cd(1, 0x14, 0x17)},
	0x19: {tb(0x02), cd(1, 0x06, 0x0a), cd(1, 0x06, 0x0a)},
	0x1a: {hp('s')},
	0x1b: {hp('b')},
	0x1c: {fx(2), cd(1, 0x04, 0x06), hp('s'), tb(0x1a)},
	0x1d: {fx(4), tb(0x04)},
	0x1e: {fx(4), fx(4)},
	0x1f: {fx(4)},
}

// metadata finds the assembly's name, version, public key and hash algorithm.
func metadata(md []byte, info *Info) (key []byte, hash uint32) {
	le := binary.LittleEndian
	if string(md[:4]) != "BSJB" {
		panic("no metadata")
	}
	p := 16 + int(le.Uint32(md[12:]))
	n := int(le.Uint16(md[p+2:]))
	p += 4
	streams := map[string][]byte{}
	for range n {
		at, size := le.Uint32(md[p:]), le.Uint32(md[p+4:])
		p += 8
		e := bytes.IndexByte(md[p:], 0)
		streams[string(md[p:p+e])] = md[at : uint64(at)+uint64(size)]
		p += (e + 4) &^ 3
	}
	t := streams["#~"]
	if t == nil {
		t = streams["#-"]
	}
	wide := t[6]
	valid := le.Uint64(t[8:])
	rows := [64]uint32{}
	p = 24
	for i := range 64 {
		if valid>>i&1 == 1 {
			rows[i] = le.Uint32(t[p:])
			p += 4
		}
	}
	if wide&0x40 != 0 { // extra data, only in uncompressed metadata
		p += 4
	}
	heap := func(c byte) int {
		if bit := map[byte]byte{'s': 1, 'g': 2, 'b': 4}[c]; wide&bit != 0 {
			return 4
		}
		return 2
	}
	for i := range 0x20 {
		if rows[i] == 0 {
			continue
		}
		size := 0
		for _, c := range schema[i] {
			switch {
			case c.fixed > 0:
				size += c.fixed
			case c.heap != 0:
				size += heap(c.heap)
			default:
				most := uint32(0)
				for _, x := range c.tables {
					most = max(most, rows[x])
				}
				if most < 1<<(16-c.tag) {
					size += 2
				} else {
					size += 4
				}
			}
		}
		p += size * int(rows[i])
	}
	if rows[0x20] == 0 {
		return nil, 0 // a module that is not an assembly by itself
	}
	r := t[p:]
	hash = le.Uint32(r)
	info.Version = fmt.Sprintf("%d.%d.%d.%d", le.Uint16(r[4:]), le.Uint16(r[6:]), le.Uint16(r[8:]), le.Uint16(r[10:]))
	r = r[16:]
	index := func(size int) (v uint32) {
		if size == 4 {
			v = le.Uint32(r)
		} else {
			v = uint32(le.Uint16(r))
		}
		r = r[size:]
		return
	}
	blob, name := index(heap('b')), index(heap('s'))
	if s := streams["#Strings"][name:]; len(s) > 0 {
		if e := bytes.IndexByte(s, 0); e >= 0 && e <= 300 {
			info.Name = string(s[:e])
		}
	}
	b := streams["#Blob"][blob:]
	size := int(b[0])
	switch {
	case b[0]&0x80 == 0:
		b = b[1:]
	case b[0]&0x40 == 0:
		size, b = int(b[0]&0x3f)<<8|int(b[1]), b[2:]
	default:
		size, b = int(b[0]&0x1f)<<24|int(b[1])<<16|int(b[2])<<8|int(b[3]), b[4:]
	}
	return b[:size], hash
}

// Span is a part of a file.
type Span struct{ At, Len int64 }

// StrongNameAt finds the strong name signature in a .NET file.
func StrongNameAt(b []byte) (s Span, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("no strong name")
		}
	}()
	r := bytes.NewReader(b)
	f, err := pe.NewFile(r)
	if err != nil {
		return s, err
	}
	im := &image{r: r, size: int64(len(b)), f: f}
	if h, ok := f.OptionalHeader.(*pe.OptionalHeader32); ok {
		im.dirs = h.DataDirectory[:]
	} else {
		im.dirs = f.OptionalHeader.(*pe.OptionalHeader64).DataDirectory[:]
	}
	cli := im.bytes(im.offset(im.dirs[14].VirtualAddress), 72)
	return Span{im.offset(binary.LittleEndian.Uint32(cli[32:])), int64(binary.LittleEndian.Uint32(cli[36:]))}, nil
}
