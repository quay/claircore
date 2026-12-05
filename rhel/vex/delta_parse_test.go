package vex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/snappy"

	"github.com/quay/claircore/toolkit/types/csaf"
)

const (
	deltaFixture = "testdata/cve-2024-24786-simple.json"
	deltaID      = "CVE-2024-24786"
)

func deltaAdvisory(t *testing.T, status string, descriptions ...string) string {
	t.Helper()
	raw, err := os.ReadFile(deltaFixture)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := csaf.Parse(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	v := doc.Vulnerabilities[0]
	doc.Document.Tracking.Status = status
	doc.Vulnerabilities = make([]csaf.Vulnerability, 0, len(descriptions))
	for _, description := range descriptions {
		v.Notes = []csaf.Note{{Category: "description", Text: description}}
		doc.Vulnerabilities = append(doc.Vulnerabilities, v)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func encodeDeltaSpool(tb testing.TB, data []byte) []byte {
	tb.Helper()
	var spool bytes.Buffer
	w := snappy.NewBufferedWriter(&spool)
	if _, err := w.Write(data); err != nil {
		tb.Fatal(err)
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return spool.Bytes()
}

func checkDeltaSpool(t *testing.T, spool []byte, want, wantDeleted []string) {
	t.Helper()
	var u Updater
	vulns, deleted, err := u.DeltaParse(t.Context(), io.NopCloser(bytes.NewReader(spool)))
	if err != nil {
		t.Fatal(err)
	}
	if cap(vulns) != len(vulns) {
		t.Errorf("capacity = %d for %d findings", cap(vulns), len(vulns))
	}
	var got []string
	for _, v := range vulns {
		if v.Name != deltaID {
			t.Errorf("advisory ID = %q, want %q", v.Name, deltaID)
		}
		got = append(got, v.Description)
	}
	if !slices.Equal(got, want) || !slices.Equal(deleted, wantDeleted) {
		t.Errorf("got descriptions %q, deleted %q; want %q, %q", got, deleted, want, wantDeleted)
	}
}

func TestDeltaParseAdvisoryReplacement(t *testing.T) {
	t.Parallel()
	old := deltaAdvisory(t, "final", "old")
	newer := deltaAdvisory(t, "final", "new")
	more := deltaAdvisory(t, "final", "one", "two")
	deletion := deltaAdvisory(t, "deleted")
	empty := deltaAdvisory(t, "final")
	deleted := []string{deltaID}
	for _, tc := range []struct {
		name        string
		first, next string
		want        []string
		wantDeleted []string
	}{
		{"duplicate", old, old, []string{"old"}, nil},
		{"fewer", more, newer, []string{"new"}, nil},
		{"more", old, more, []string{"one", "two"}, nil},
		{"different", old, newer, []string{"new"}, nil},
		{"deleted", old, deletion, nil, deleted},
		{"no findings", old, empty, nil, deleted},
		{"reactivated", deletion, newer, []string{"new"}, deleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spool := encodeDeltaSpool(t, []byte(tc.first+"\n"+tc.next+"\n"))
			checkDeltaSpool(t, spool, tc.want, tc.wantDeleted)
		})
	}
}

func TestDeltaParseSpoolFraming(t *testing.T) {
	t.Parallel()
	deletion := deltaAdvisory(t, "deleted")
	active := deltaAdvisory(t, "final", "active")
	for _, tc := range []struct{ name, spool string }{
		{"no final newline", deletion + "\n" + active},
		{"multiline JSON", deletion + "\n" + strings.Replace(active, "{", "{\n", 1) + "\n"},
		{"adjacent objects", deletion + active + "\n"},
		{"blank lines", "\n\n" + deletion + "\n \t\n" + active + "\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkDeltaSpool(t, encodeDeltaSpool(t, []byte(tc.spool)), []string{"active"}, []string{deltaID})
		})
	}
}

func TestDeltaParseRejectsTruncatedSpool(t *testing.T) {
	t.Parallel()
	prefix := deltaAdvisory(t, "deleted") + "\n" + deltaAdvisory(t, "final", "active") + "\n"
	var spool bytes.Buffer
	w := snappy.NewBufferedWriter(&spool)
	if _, err := io.WriteString(w, prefix); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	// Flush the complete advisories before writing the chunk to truncate.
	boundary := spool.Len()
	checkDeltaSpool(t, spool.Bytes(), []string{"active"}, []string{deltaID})
	if _, err := io.WriteString(w, deltaAdvisory(t, "final", "next")+"\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"JSON", encodeDeltaSpool(t, []byte(prefix+`{"document":`))},
		{"Snappy chunk header", spool.Bytes()[:boundary+1]},
		{"Snappy chunk data", spool.Bytes()[:spool.Len()-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var u Updater
			vulns, deleted, err := u.DeltaParse(t.Context(), io.NopCloser(bytes.NewReader(tc.data)))
			if err == nil || vulns != nil || deleted != nil {
				t.Fatalf("findings = %d, deletions = %d, err = %v; want nil results and an error", len(vulns), len(deleted), err)
			}
		})
	}
}

func TestDeltaParseCanceledContext(t *testing.T) {
	t.Parallel()
	spool := encodeDeltaSpool(t, []byte(deltaAdvisory(t, "final", "active")+"\n"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var u Updater
	vulns, deleted, err := u.DeltaParse(ctx, io.NopCloser(bytes.NewReader(spool)))
	if !errors.Is(err, context.Canceled) || vulns != nil || deleted != nil {
		t.Fatalf("findings = %d, deletions = %d, err = %v; want nil results and context.Canceled", len(vulns), len(deleted), err)
	}
}

func BenchmarkDeltaParse(b *testing.B) {
	var data bytes.Buffer
	for _, fixture := range []string{
		deltaFixture,
		"testdata/cve-2023-4154.json",
		"testdata/cve-2023-38545.json",
		"testdata/cve-2022-1705.json",
	} {
		raw, err := os.ReadFile(fixture)
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Compact(&data, raw); err != nil {
			b.Fatal(err)
		}
		data.WriteByte('\n')
	}
	spool := encodeDeltaSpool(b, data.Bytes())
	var u Updater
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := u.DeltaParse(ctx, io.NopCloser(bytes.NewReader(spool))); err != nil {
			b.Fatal(err)
		}
	}
}
