package vex

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"

	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/test"
	testvex "github.com/quay/claircore/test/vex"
	"github.com/quay/claircore/toolkit/types/csaf"
)

func TestFactory(t *testing.T) {
	ctx := test.Logging(t)
	root, c := testvex.ServeSecDB(ctx, t, "testdata/server.txtar")
	fac := &Factory{}
	err := fac.Configure(ctx, func(v any) error {
		cf := v.(*FactoryConfig)
		cf.URL = root + "/"
		return nil
	}, c)
	if err != nil {
		t.Fatal(err)
	}

	s, err := fac.UpdaterSet(ctx)
	if err != nil {
		t.Error(err)
	}
	if len(s.Updaters()) != 1 {
		t.Fatalf("expected 1 updater in the updaterset but got %d", len(s.Updaters()))
	}
	upd := s.Updaters()[0].(*Updater)
	data, fp, err := upd.Fetch(ctx, "")
	if err != nil {
		t.Fatalf("error Fetching, cannot continue: %v", err)
	}
	defer data.Close()
	// Check fingerprint.
	f, err := parseFingerprint(fp)
	if err != nil {
		t.Fatalf("fingerprint cannot be parsed: %v", err)
	}
	if f.changesEtag != "something" {
		t.Errorf("bad etag for the changes.csv endpoint: %s", f.changesEtag)
	}
	if f.deletionsEtag != "somethingelse" {
		t.Errorf("bad etag for the deletions.csv endpoint: %s", f.deletionsEtag)
	}

	// Check saved vulns
	expectedLnCt := 7
	lnCt := 0
	r := bufio.NewReader(snappy.NewReader(data))
	for b, err := r.ReadBytes('\n'); err == nil; b, err = r.ReadBytes('\n') {
		_, err := csaf.Parse(bytes.NewReader(b))
		if err != nil {
			t.Error(err)
		}
		lnCt++
	}
	if lnCt != expectedLnCt {
		t.Errorf("got %d entries but expected %d", lnCt, expectedLnCt)
	}

	t.Run("unchanged", func(t *testing.T) {
		data, gotFP, err := upd.Fetch(ctx, fp)
		if data != nil {
			data.Close()
			t.Error("unchanged fetch returned a stream")
		}
		if !errors.Is(err, driver.Unchanged) || gotFP != fp {
			t.Fatalf("unchanged fetch returned fingerprint %q, error %v; want %q, %v", gotFP, err, fp, driver.Unchanged)
		}
	})

	t.Run("deletion only", func(t *testing.T) {
		previous := *f
		previous.deletionsEtag = "old"
		previous.requestTime = time.Date(2023, time.December, 11, 0, 0, 0, 0, time.UTC)
		data, _, err := upd.Fetch(ctx, driver.Fingerprint(previous.String()))
		if err != nil {
			t.Fatal(err)
		}
		defer data.Close()
		vulns, deleted, err := upd.DeltaParse(ctx, data)
		if err != nil {
			t.Fatal(err)
		}
		if len(vulns) != 0 || len(deleted) != 1 || deleted[0] != "CVE-2024-0002" {
			t.Fatalf("got %d findings and deletions %v; want no findings and CVE-2024-0002 deleted", len(vulns), deleted)
		}
	})

	t.Run("archive reload with unchanged feeds", func(t *testing.T) {
		previous := *f
		previous.version = "9" // Before the RPM package-kind correction.
		data, gotFP, err := upd.Fetch(ctx, driver.Fingerprint(previous.String()))
		if err != nil {
			t.Fatal(err)
		}
		defer data.Close()
		archive, err := io.ReadAll(snappy.NewReader(data))
		if err != nil {
			t.Fatalf("reading reloaded archive: %v", err)
		}
		if len(archive) == 0 {
			t.Fatal("expected archive data after the updater version changed")
		}
		reloaded, err := parseFingerprint(gotFP)
		if err != nil || reloaded.version != f.version {
			t.Fatalf("reload returned fingerprint %q, error %v; want version %q", gotFP, err, f.version)
		}
	})
}

func TestFetchDeletionWithoutETag(t *testing.T) {
	const changesETag = `"changes"`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+changesFile, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", changesETag)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /"+deletionsFile, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("2023/cve-2023-0001.json,2023-12-12T00:00:00Z\n"))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	base, err := url.Parse(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	upd := &Updater{url: base, client: server.Client()}
	previous := fingerprint{
		changesEtag: changesETag,
		requestTime: time.Date(2023, time.December, 11, 0, 0, 0, 0, time.UTC),
		version:     upd.fingerprintVersion(),
	}

	ctx := t.Context()
	data, _, err := upd.Fetch(ctx, driver.Fingerprint(previous.String()))
	if err != nil {
		t.Fatalf("fetch with no deletions ETag: %v", err)
	}
	defer data.Close()

	vulns, deleted, err := upd.DeltaParse(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 0 || len(deleted) != 1 || deleted[0] != "CVE-2023-0001" {
		t.Fatalf("got %d findings and deletions %v; want no findings and CVE-2023-0001 deleted", len(vulns), deleted)
	}
}
