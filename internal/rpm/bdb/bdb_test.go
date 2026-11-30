package bdb

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/quay/claircore/internal/rpm/rpmdb"
	"github.com/quay/claircore/test"
)

func TestLoadPackage(t *testing.T) {
	dir := os.DirFS("testdata")
	ms, err := fs.Glob(dir, "*Packages")
	if err != nil || len(ms) == 0 {
		t.Fatalf("error or not enough matches: %v/%d", err, len(ms))
	}
	for _, n := range ms {
		t.Run(n, func(t *testing.T) {
			ctx := test.Logging(t)
			b, err := fs.ReadFile(dir, n)
			if err != nil {
				t.Fatal(err)
			}
			pkgf := bytes.NewReader(b)
			var pkg PackageDB
			if err := pkg.Parse(pkgf); err != nil {
				t.Fatal(err)
			}
			ct := 0
			for rd, err := range pkg.Headers(ctx) {
				if err != nil {
					t.Error(err)
					continue
				}
				var h rpmdb.Header
				if err := h.Parse(ctx, rd); err != nil {
					t.Fatal(err)
				}
				ct++
				var found bool
				for i := range h.Infos {
					if h.Infos[i].Tag == rpmdb.TagName {
						v, err := h.ReadData(ctx, &h.Infos[i])
						if err != nil {
							t.Error(err)
							continue
						}
						t.Logf("package: %q", v)
						found = true
						break
					}
				}
				if !found {
					t.Error(`missing "name" tag`)
				}
			}
			t.Logf("got %d headers", ct)

			wn := strings.Replace(n, ".Packages", ".want.json", 1)
			switch _, err := fs.Stat(dir, wn); {
			case err == nil:
			case errors.Is(err, fs.ErrNotExist):
				return
			default:
				t.Fatalf("unexpected fixture error: %v", err)
			}
			b, err = fs.ReadFile(dir, wn)
			if err != nil {
				t.Fatal(err)
			}
			var checks PackageChecks
			if err := json.Unmarshal(b, &checks); err != nil {
				t.Fatal(err)
			}

			if got, want := ct, checks.Count; got != want {
				t.Errorf("bad number of packages: got: %d, want: %d", got, want)
			}
		})
	}
}

type PackageChecks struct {
	Count int `json:"count"`
}

func TestUninitializedBuckets(t *testing.T) {
	for _, ord := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(ord.String(), func(t *testing.T) {
			for _, populated := range []int{-1, 0, 1} {
				name := "empty"
				if populated >= 0 {
					name = []string{"populated-first", "populated-last"}[populated]
				}
				t.Run(name, func(t *testing.T) {
					// Model the native empty database with two buckets. Populate
					// either bucket to check that an unwritten neighbor neither
					// hides records nor ends iteration over the database.
					const size = 4096
					lsn := uint64(1 << 32) // NOT_LOGGED: file 0, offset 1.
					if ord == binary.BigEndian {
						lsn = 1
					}
					m := hashmeta{meta: meta{
						LSN: lsn, Magic: 0x00061561, Version: 9,
						PageSize: size, Type: PageTypeHashMeta, LastPageNo: 2,
					}, MaxBucket: 1, HighMask: 1, Spares: [32]uint32{1, 1}}
					b := make([]byte, 3*size)
					if _, err := binary.Encode(b, ord, m); err != nil {
						t.Fatal(err)
					}
					want := []byte("RPM header data")
					for bucket := range 2 {
						if populated >= 0 && bucket != populated {
							continue
						}
						// In the empty case only the final bucket is initialized.
						if populated < 0 && bucket == 0 {
							continue
						}
						pg := b[(bucket+1)*size : (bucket+2)*size]
						h := hashpage{LSN: m.LSN, PageNo: uint32(bucket + 1), Type: PageTypeHash}
						if populated >= 0 {
							h.Entries = 2
							key := size - 2 // Type and a nonzero key.
							value := key - 1 - len(want)
							ord.PutUint16(pg[pageSize:], uint16(key))
							ord.PutUint16(pg[pageSize+2:], uint16(value))
							pg[key], pg[key+1] = byte(HashPageTypeKeyData), 1
							pg[value] = byte(HashPageTypeKeyData)
							copy(pg[value+1:], want)
						}
						if _, err := binary.Encode(pg, ord, h); err != nil {
							t.Fatal(err)
						}
					}
					var db PackageDB
					if err := db.Parse(bytes.NewReader(b)); err != nil {
						t.Fatal(err)
					}
					count := 0
					for rd, err := range db.Headers(t.Context()) {
						if err != nil {
							t.Fatal(err)
						}
						got, err := io.ReadAll(io.NewSectionReader(rd, 0, int64(len(want)+1)))
						if err != nil || !bytes.Equal(got, want) {
							t.Fatalf("header = %q, %v; want %q", got, err, want)
						}
						count++
					}
					expected := 0
					if populated >= 0 {
						expected = 1
					}
					if count != expected {
						t.Errorf("got %d headers, want %d", count, expected)
					}
				})
			}
		})
	}
}

func TestReadHashpage(t *testing.T) {
	for _, ord := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(ord.String(), func(t *testing.T) {
			const size = 4096
			for name, tc := range map[string]struct {
				header hashpage
				length int
				offset int
				want   string
			}{
				"unwritten":               {length: size},
				"initialized":             {header: hashpage{LSN: 1 << 32, PageNo: 1, Type: PageTypeHash}, length: size},
				"stale initialized LSN":   {header: hashpage{PageNo: 1, Type: PageTypeHash}, length: size, want: "stale lsn"},
				"wrong type":              {header: hashpage{LSN: 1 << 32, PageNo: 1, Type: PageTypeOverflow}, length: size, want: "unexpected page type"},
				"metadata with zero page": {header: hashpage{LSN: 1 << 32, Type: PageTypeHashMeta}, length: size, want: "unexpected page type"},
				"nonzero page number":     {header: hashpage{PageNo: 1}, length: size, want: "stale lsn"},
				"nonzero entries":         {header: hashpage{Entries: 2}, length: size, want: "stale lsn"},
				"nonzero next page":       {header: hashpage{NextPageNo: 2}, length: size, want: "stale lsn"},
				"nonzero previous page":   {header: hashpage{PrevPageNo: 2}, length: size, want: "stale lsn"},
				"nonzero LSN":             {header: hashpage{LSN: 1 << 32}, length: size, want: "unexpected page type"},
				"nonzero free offset":     {length: size, offset: 22, want: "nonzero data"},
				"nonzero level":           {length: size, offset: 24, want: "nonzero data"},
				"nonzero payload":         {length: size, offset: pageSize, want: "nonzero data"},
				"nonzero last byte":       {length: size, offset: size - 1, want: "nonzero data"},
				"missing page":            {want: "EOF"},
				"short header":            {length: pageSize - 1, want: "unexpected EOF"},
				"header only":             {length: pageSize, want: "EOF"},
				"short page":              {length: size - 1, want: "EOF"},
			} {
				t.Run(name, func(t *testing.T) {
					b := make([]byte, size)
					if _, err := binary.Encode(b, ord, tc.header); err != nil {
						t.Fatal(err)
					}
					if tc.offset != 0 {
						b[tc.offset] = 1
					}
					db := PackageDB{ord: ord, m: hashmeta{meta: meta{LSN: 1 << 32, PageSize: size}}}
					h, err := db.readHashpage(io.NewSectionReader(bytes.NewReader(b[:tc.length]), 0, size))
					if tc.want != "" {
						if err == nil || !strings.Contains(err.Error(), tc.want) {
							t.Fatalf("error = %v, want %q", err, tc.want)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if h.Type != PageTypeHash || h.Entries != 0 || h.NextPageNo != 0 {
						t.Errorf("not an empty hash page: %+v", h)
					}
				})
			}
		})
	}
}
