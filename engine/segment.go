package engine

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"sync"

	"webtrafficmonitor/parse"
)

// A segment file holds one hour of requests as a run of blocks:
//   uint32 compressed length, uint32 crc32 of the compressed bytes, deflate data
// Requests inside a block are varint/length-prefixed records.

func putStr(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func encode(b []byte, r *parse.Record) []byte {
	b = binary.AppendVarint(b, r.Time)
	b = binary.AppendUvarint(b, uint64(r.Status))
	b = binary.AppendUvarint(b, uint64(r.Bytes))
	b = binary.AppendVarint(b, r.LatencyUS)
	b = binary.AppendUvarint(b, uint64(r.Threat))
	b = append(b, byte(r.TLS))
	for _, s := range [...]string{r.IP, r.Host, r.Method, r.Path, r.Query, r.Referer, r.UA, r.User, r.Note, r.Change} {
		b = putStr(b, clip(s, 8192))
	}
	return b
}

var errCorrupt = errors.New("corrupt segment")

func decodeRec(b []byte, r *parse.Record) ([]byte, error) {
	bad := false
	iv := func() int64 {
		v, n := binary.Varint(b)
		if n <= 0 {
			bad = true
			return 0
		}
		b = b[n:]
		return v
	}
	uv := func() uint64 {
		v, n := binary.Uvarint(b)
		if n <= 0 {
			bad = true
			return 0
		}
		b = b[n:]
		return v
	}
	r.Time = iv()
	r.Status = int(uv())
	r.Bytes = int64(uv())
	r.LatencyUS = iv()
	r.Threat = parse.Threat(uv())
	r.TLS = parse.TLS(uv())
	for _, p := range [...]*string{&r.IP, &r.Host, &r.Method, &r.Path, &r.Query, &r.Referer, &r.UA, &r.User, &r.Note, &r.Change} {
		n := uv()
		if bad || n > uint64(len(b)) {
			return nil, errCorrupt
		}
		*p = string(b[:n])
		b = b[n:]
	}
	if bad || r.Status > 999 {
		return nil, errCorrupt
	}
	return b, nil
}

func appendBlock(path string, at int64, data []byte) (int64, error) {
	var z bytes.Buffer
	z.Write(make([]byte, 8))
	w, _ := flate.NewWriter(&z, flate.BestSpeed)
	w.Write(data)
	w.Close()
	b := z.Bytes()
	binary.LittleEndian.PutUint32(b, uint32(len(b)-8))
	binary.LittleEndian.PutUint32(b[4:], crc32.ChecksumIEEE(b[8:]))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return at, err
	}
	defer f.Close()
	if _, err := f.WriteAt(b, at); err != nil {
		return at, err
	}
	return at + int64(len(b)), f.Sync()
}

// readSegment calls fn for each request in the first n bytes. It returns how
// many bytes were good, which is less than n if the file is damaged.
func readSegment(path string, n int64, fn func(*parse.Record) bool) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(io.LimitReader(f, n), 1<<16)
	var hdr [8]byte
	good := int64(0)
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if err == io.EOF {
				return good, nil
			}
			return good, errCorrupt
		}
		size := binary.LittleEndian.Uint32(hdr[:])
		if size > 64<<20 {
			return good, errCorrupt
		}
		z := make([]byte, size)
		if _, err := io.ReadFull(br, z); err != nil {
			return good, errCorrupt
		}
		if crc32.ChecksumIEEE(z) != binary.LittleEndian.Uint32(hdr[4:]) {
			return good, errCorrupt
		}
		b, err := io.ReadAll(flate.NewReader(bytes.NewReader(z)))
		if err != nil {
			return good, errCorrupt
		}
		for len(b) > 0 {
			var r parse.Record
			if b, err = decodeRec(b, &r); err != nil {
				return good, err
			}
			if !fn(&r) {
				return good, nil
			}
		}
		good += int64(size) + 8
	}
}

// block is where a block of requests is in its segment.
type block struct {
	at   int64
	size uint32
	sum  uint32
}

// blockKey identifies a block even if its segment was deleted and made again.
type blockKey struct {
	path string
	block
}

type timeRange struct{ from, to int64 } // both included

// blocks lists the blocks in the first n bytes without reading them.
func blocks(f *os.File, n int64) (l []block, err error) {
	var hdr [8]byte
	for at := int64(0); at < n; {
		if _, err := f.ReadAt(hdr[:], at); err != nil {
			return l, errCorrupt
		}
		b := block{at, binary.LittleEndian.Uint32(hdr[:]), binary.LittleEndian.Uint32(hdr[4:])}
		at += 8 + int64(b.size)
		if b.size > 64<<20 || at > n {
			return l, errCorrupt
		}
		l = append(l, b)
	}
	return l, nil
}

// readBlock returns the encoded requests of a block.
func readBlock(f *os.File, b block) ([]byte, error) {
	z := make([]byte, b.size)
	if _, err := f.ReadAt(z, b.at+8); err != nil || crc32.ChecksumIEEE(z) != b.sum {
		return nil, errCorrupt
	}
	d, err := io.ReadAll(flate.NewReader(bytes.NewReader(z)))
	if err != nil {
		return nil, errCorrupt
	}
	return d, nil
}

// maxRanges bounds the memory for remembered block times.
const maxRanges = 20_000

// blockTimes remembers from when to when the requests of a block are, so a
// search that goes on from an earlier page can pass over most blocks.
type blockTimes struct {
	mu sync.Mutex
	m  map[blockKey]timeRange
}

func (t *blockTimes) get(k blockKey) (timeRange, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.m[k]
	return r, ok
}

func (t *blockTimes) put(k blockKey, r timeRange) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil || len(t.m) >= maxRanges {
		t.m = map[blockKey]timeRange{}
	}
	t.m[k] = r
}
