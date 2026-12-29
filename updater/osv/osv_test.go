package osv

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unique"

	"github.com/Masterminds/semver"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/quay/claircore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/test"
)

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(&apiStub{t, ""})
	defer srv.Close()
	ctx := test.Logging(t)

	f := Factory{}
	cfgFunc := func(v any) error {
		cfg := v.(*FactoryConfig)
		cfg.URL = srv.URL
		return nil
	}
	if err := f.Configure(ctx, cfgFunc, srv.Client()); err != nil {
		t.Error(err)
	}

	s, err := f.UpdaterSet(ctx)
	if err != nil {
		t.Error(err)
	}
	if len(s.Updaters()) == 0 {
		t.Errorf("expected more than 0 updaters")
	}

	for _, u := range s.Updaters() {
		rc, fp, err := u.Fetch(ctx, driver.Fingerprint(""))
		if err != nil {
			t.Error(err)
		}
		_ = fp
		if rc != nil {
			rc.Close()
		}

	}
}

// EcosystemsStub serves an "ecosystems.txt" with support for conditional
// requests. It's also an [http.RoundTripper] that counts unclosed bodies.
type ecosystemsStub struct {
	list     string
	etag     string
	truncate bool

	status int // Status of the last response.
	next   http.RoundTripper
	open   atomic.Int64
}

func (e *ecosystemsStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("etag", e.etag)
	e.status = http.StatusOK
	if r.Header.Get("if-none-match") == e.etag {
		e.status = http.StatusNotModified
		w.WriteHeader(e.status)
		return
	}
	if e.truncate {
		w.Header().Set("content-length", strconv.Itoa(len(e.list)+1))
	}
	io.WriteString(w, e.list)
}

func (e *ecosystemsStub) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := e.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	e.open.Add(1)
	res.Body = &countedBody{ReadCloser: res.Body, open: &e.open}
	return res, nil
}

type countedBody struct {
	io.ReadCloser
	open *atomic.Int64
}

func (b *countedBody) Close() error {
	b.open.Add(-1)
	return b.ReadCloser.Close()
}

func TestUpdaterSetNotModified(t *testing.T) {
	setup := func(t *testing.T) (*Factory, *ecosystemsStub, func(allow ...string)) {
		stub := &ecosystemsStub{list: "Go\nnpm\nPyPI\n", etag: `"1"`}
		srv := httptest.NewServer(stub)
		t.Cleanup(srv.Close)
		stub.next = srv.Client().Transport
		f := new(Factory)
		configure := func(allow ...string) {
			t.Helper()
			cfgFunc := func(v any) error {
				cfg := v.(*FactoryConfig)
				cfg.URL = srv.URL
				cfg.Allowlist = allow
				return nil
			}
			if err := f.Configure(test.Logging(t), cfgFunc, &http.Client{Transport: stub}); err != nil {
				t.Fatal(err)
			}
		}
		return f, stub, configure
	}
	// Check calls UpdaterSet and reports the returned set.
	check := func(t *testing.T, f *Factory, stub *ecosystemsStub, status int, want ...string) driver.UpdaterSet {
		t.Helper()
		s, err := f.UpdaterSet(test.Logging(t))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := stub.status, status; got != want {
			t.Errorf("unexpected response status: got: %d, want: %d", got, want)
		}
		if n := stub.open.Load(); n != 0 {
			t.Errorf("found %d unclosed response bodies", n)
		}
		var got []string
		for _, u := range s.Updaters() {
			got = append(got, u.Name())
		}
		slices.Sort(got)
		if !cmp.Equal(got, want) {
			t.Fatal(cmp.Diff(got, want))
		}
		return s
	}

	t.Run("Unchanged", func(t *testing.T) {
		f, stub, configure := setup(t)
		configure("go", "npm")
		check(t, f, stub, http.StatusOK, "osv/go", "osv/npm")
		check(t, f, stub, http.StatusNotModified, "osv/go", "osv/npm")
		check(t, f, stub, http.StatusNotModified, "osv/go", "osv/npm")
	})
	t.Run("Changed", func(t *testing.T) {
		f, stub, configure := setup(t)
		configure()
		check(t, f, stub, http.StatusOK, "osv/go", "osv/npm", "osv/pypi")
		stub.list, stub.etag = "Go\nMaven\n", `"2"`
		check(t, f, stub, http.StatusOK, "osv/go", "osv/maven")
		check(t, f, stub, http.StatusNotModified, "osv/go", "osv/maven")
	})
	t.Run("Truncated", func(t *testing.T) {
		f, stub, configure := setup(t)
		configure()
		stub.truncate = true
		if _, err := f.UpdaterSet(test.Logging(t)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("unexpected error: got: %v, want: %v", err, io.ErrUnexpectedEOF)
		}
		stub.truncate = false
		check(t, f, stub, http.StatusOK, "osv/go", "osv/npm", "osv/pypi")
	})
	t.Run("Reconfigured", func(t *testing.T) {
		f, stub, configure := setup(t)
		configure("go")
		check(t, f, stub, http.StatusOK, "osv/go")
		configure("npm")
		check(t, f, stub, http.StatusOK, "osv/npm")
	})
	t.Run("Modified", func(t *testing.T) {
		// Changes to a returned set must not show up in later ones.
		f, stub, configure := setup(t)
		configure("go")
		for _, status := range []int{http.StatusOK, http.StatusNotModified, http.StatusNotModified} {
			s := check(t, f, stub, status, "osv/go")
			u := s.Updaters()[0].(*updater)
			if got, want := u.uri.String(), f.root.JoinPath("Go", "all.zip").String(); got != want {
				t.Errorf("unexpected updater URL: got: %q, want: %q", got, want)
			}
			cfgFunc := func(v any) error {
				v.(*UpdaterConfig).URL = "http://example.com/"
				return nil
			}
			if err := u.Configure(test.Logging(t), cfgFunc, new(http.Client)); err != nil {
				t.Error(err)
			}
			if err := s.RegexFilter("^$"); err != nil {
				t.Error(err)
			}
		}
	})
}

type apiStub struct {
	*testing.T
	path string
}

func (a *apiStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.Logf("req: %s", r.RequestURI)
	sys := os.DirFS(filepath.Join("testdata", a.path))
	p := r.URL.Path
	switch {
	case p == "/ecosystems.txt":
		out := bufio.NewWriter(w)
		defer out.Flush()
		fmt.Fprintln(out, "testing_ecosystem")
		ms, err := fs.Glob(sys, "*.zip")
		if err != nil {
			panic(err) // can only ever be ErrBadPatern
		}
		for _, m := range ms {
			fmt.Fprintln(out, strings.TrimSuffix(m, ".zip"))
		}
	case strings.HasSuffix(p, "all.zip"):
		w.WriteHeader(http.StatusOK)
		n := strings.ToLower(path.Dir(p)[1:]) + ".zip"
		a.Logf("serving %q", n)
		if f, err := sys.Open(n); errors.Is(err, nil) {
			defer f.Close()
			if _, err := io.Copy(w, f); err != nil {
				a.Error(err)
			}
			return
		}
		z := zip.NewWriter(w)
		if err := z.SetComment("empty zip"); err != nil {
			a.Error(err)
		}
		if err := z.Close(); err != nil {
			a.Error(err)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestParse(t *testing.T) {
	srv := httptest.NewServer(&apiStub{t, ""})
	defer srv.Close()
	ctx := test.Logging(t)

	f := Factory{}
	cfgFunc := func(v any) error {
		cfg := v.(*FactoryConfig)
		cfg.URL = srv.URL
		return nil
	}
	if err := f.Configure(ctx, cfgFunc, srv.Client()); err != nil {
		t.Error(err)
	}
	s, err := f.UpdaterSet(ctx)
	if err != nil {
		t.Error(err)
	}
	if len(s.Updaters()) == 0 {
		t.Errorf("expected more than 0 updaters")
	}

	for _, u := range s.Updaters() {
		rc, _, err := u.Fetch(ctx, driver.Fingerprint(""))
		if err != nil {
			t.Error(err)
		}
		defer rc.Close()
		vs, err := u.Parse(ctx, rc)
		if err != nil {
			t.Error(err)
		}
		t.Logf("parsed %d vulnerabilities", len(vs))
		if len(vs) != 0 {
			for _, v := range vs {
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetIndent("", "\t")
				if err := enc.Encode(v); err != nil {
					t.Error(err)
				}
				t.Log(buf.String())
			}
		}
	}
}

var test1Alias = claircore.Alias{Space: unique.Make(`TEST`), Name: `1`}

var insertTestCases = []struct {
	name          string
	dump          string
	ad            *advisory
	expectedVulns []claircore.Vulnerability
}{
	{
		name: "normal",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "0.4.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.0.0")),
					Upper: claircore.FromSemver(semver.MustParse("0.4.0")),
				},
				FixedInVersion: "0.4.0",
			},
		},
	},
	{
		name: "unfixed",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.0.0")),
					Upper: claircore.Version{
						Kind: "semver",
						V:    [10]int32{65535, 0, 0, 0, 0, 0, 0, 0, 0, 0},
					},
				},
				FixedInVersion: "",
			},
		},
	},
	{
		name: "two_affected",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "0.4.10",
								},
							},
						},
					},
				},
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0.5.0",
								},
								{
									Fixed: "0.5.3",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.0.0")),
					Upper: claircore.FromSemver(semver.MustParse("0.4.10")),
				},
				FixedInVersion: "0.4.10",
			},
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.5.0")),
					Upper: claircore.FromSemver(semver.MustParse("0.5.3")),
				},
				FixedInVersion: "0.5.3",
			},
		},
	},
	{
		name: "three_fixes",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "2.1.16",
								},
								{
									Introduced: "2.2.0",
								},
								{
									Fixed: "2.2.10",
								},
								{
									Introduced: "2.3.0",
								},
								{
									Fixed: "2.3.5",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.0.0")),
					Upper: claircore.FromSemver(semver.MustParse("2.1.16")),
				},
				FixedInVersion: "2.1.16",
			},
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("2.2.0")),
					Upper: claircore.FromSemver(semver.MustParse("2.2.10")),
				},
				FixedInVersion: "2.2.10",
			},
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("2.3.0")),
					Upper: claircore.FromSemver(semver.MustParse("2.3.5")),
				},
				FixedInVersion: "2.3.5",
			},
		},
	},
	{
		name: "two_fixes_one_unfixed",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "2.1.16",
								},
								{
									Introduced: "2.2.0",
								},
								{
									Fixed: "2.2.10",
								},
								{
									Introduced: "2.3.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("0.0.0")),
					Upper: claircore.FromSemver(semver.MustParse("2.1.16")),
				},
				FixedInVersion: "2.1.16",
			},
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("2.2.0")),
					Upper: claircore.FromSemver(semver.MustParse("2.2.10")),
				},
				FixedInVersion: "2.2.10",
			},
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("2.3.0")),
					Upper: claircore.Version{
						Kind: "semver",
						V:    [10]int32{65535, 0, 0, 0, 0, 0, 0, 0, 0, 0},
					},
				},
				FixedInVersion: "",
			},
		},
	},
	{
		// In this situation we're just expecting the last one.
		name: "two_consecutive_introduced_invalid",
		dump: "go",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "2.2.0",
								},
								{
									Introduced: "2.3.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Range: &claircore.Range{
					Lower: claircore.FromSemver(semver.MustParse("2.3.0")),
					Upper: claircore.Version{
						Kind: "semver",
						V:    [10]int32{65535, 0, 0, 0, 0, 0, 0, 0, 0, 0},
					},
				},
				FixedInVersion: "",
			},
		},
	},
	{
		name: "ecosystem_multi",
		dump: "pypi",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "PyPI",
						Name:      "cherrypy",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "2.1.1",
								},
								{
									Introduced: "3.0",
								},
								{
									Fixed: "3.0.2",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:           "TEST-1",
				Updater:        "test",
				Self:           test1Alias,
				Range:          nil,
				FixedInVersion: "fixed=2.1.1",
			},
			{
				Name:           "TEST-1",
				Updater:        "test",
				Self:           test1Alias,
				Range:          nil,
				FixedInVersion: "fixed=3.0.2&introduced=3.0",
			},
		},
	},
	{
		name: "ecosystem_unfixed",
		dump: "pypi",
		ad: &advisory{
			ID:      "TEST-1",
			Aliases: []string{"CVE-1970-0001"},
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "PyPI",
						Name:      "cherrypy",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "3.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:    "TEST-1",
				Updater: "test",
				Self:    test1Alias,
				Aliases: []claircore.Alias{
					{Space: unique.Make(`CVE`), Name: "1970-0001"},
				},
				Links:          "https://osv.dev/vulnerability/CVE-1970-0001",
				Range:          nil,
				FixedInVersion: "introduced=3.0",
			},
		},
	},
	{
		name: "same package different ranges",
		dump: "maven",
		ad: &advisory{
			ID: "TEST-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "Maven",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "0.4.0",
								},
							},
						},
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "1.0.0",
								},
								{
									Fixed: "1.2.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name:           "TEST-1",
				Updater:        "test",
				Self:           test1Alias,
				FixedInVersion: "fixed=0.4.0",
			},
			{
				Name:           "TEST-1",
				Updater:        "test",
				Self:           test1Alias,
				FixedInVersion: "fixed=1.2.0&introduced=1.0.0",
			},
		},
	},
	{
		name: "npm_ecosystem_range_skipped",
		dump: "npm",
		ad: &advisory{
			ID: "GHSA-test-npm-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "npm",
						Name:      "nocodb",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "2026.04.1",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: nil,
	},
	{
		name: "go_ecosystem_range_skipped",
		dump: "go",
		ad: &advisory{
			ID: "GHSA-test-go-1",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "Go",
						Name:      "example.com/module",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "1.2.3",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: nil,
	},
	{
		name: "skip_other_ecosystems",
		dump: "pypi",
		ad: &advisory{
			ID: "GHSA-3644-q5cj-c5c7",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "PyPI",
						Name:      "langsmith",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "0.8.0",
								},
							},
						},
					},
				},
				{
					Package: _package{
						Ecosystem: "npm",
						Name:      "langsmith",
					},
					Ranges: []_range{
						{
							Type: "SEMVER",
							Events: []rangeEvent{
								{
									Introduced: "0",
								},
								{
									Fixed: "0.6.0",
								},
							},
						},
					},
				},
			},
		},
		expectedVulns: []claircore.Vulnerability{
			{
				Name: "GHSA-3644-q5cj-c5c7",
				Self: claircore.Alias{
					Space: unique.Make(`GHSA`),
					Name:  "3644-q5cj-c5c7",
				},
				Updater:        "test",
				Range:          nil,
				FixedInVersion: "fixed=0.8.0",
			},
		},
	},
}

// cmpIgnore will ignore everything expect the Name, Updater, Range and FixedInVersion.
var cmpIgnore = cmpopts.IgnoreFields(
	claircore.Vulnerability{}, "ID", "Updater", "Description", "Severity", "NormalizedSeverity", "Package", "Repo")

func TestInsert(t *testing.T) {
	for _, tt := range insertTestCases {
		t.Run(tt.name, func(t *testing.T) {
			ctx := test.Logging(t)
			ecs := newECS("test")

			log := slog.Default()
			err := ecs.Insert(ctx, log, nil, tt.dump, tt.ad)
			if err != nil {
				t.Error("got error Inserting advisory", err)
			}
			if len(ecs.Vulnerability) != len(tt.expectedVulns) {
				t.Fatalf("should have %d vulnerability but got %d", len(tt.expectedVulns), len(ecs.Vulnerability))
			}

			if !cmp.Equal(ecs.Vulnerability, tt.expectedVulns, cmpIgnore) {
				t.Error(cmp.Diff(ecs.Vulnerability, tt.expectedVulns, cmpIgnore))
			}
		})
	}
}

var severityTestCases = []struct {
	name                       string
	a                          *advisory
	expectedNormalizedSeverity claircore.Severity
	expectedSeverity           string
}{
	{
		name: "CVSS V3 HIGH",
		a: &advisory{
			ID: "TEST-1",
			Severity: []severity{
				{
					Type:  "CVSS_V3",
					Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				},
			},
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0.1",
									Fixed:      "0.4",
								},
							},
						},
					},
				},
			},
		},
		expectedNormalizedSeverity: claircore.High,
		expectedSeverity:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	{
		name: "CVSS V2 MEDIUM",
		a: &advisory{
			ID: "TEST-2",
			Severity: []severity{
				{
					Type:  "CVSS_V2",
					Score: "AV:L/AC:H/Au:N/C:C/I:C/A:C",
				},
			},
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0.1",
									Fixed:      "0.4",
								},
							},
						},
					},
				},
			},
		},
		expectedNormalizedSeverity: claircore.Medium,
		expectedSeverity:           "AV:L/AC:H/Au:N/C:C/I:C/A:C",
	},
	{
		name: "database_specific moderate",
		a: &advisory{
			ID: "TEST-2",
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0.1",
									Fixed:      "0.4",
								},
							},
						},
					},
				},
			},
			Database: json.RawMessage([]byte(`{"severity":"moderate"}`)),
		},
		expectedNormalizedSeverity: claircore.Medium,
		expectedSeverity:           "moderate",
	},
	{
		name: "CVSS V3 HIGH and database_specific moderate",
		a: &advisory{
			ID: "TEST-2",
			Severity: []severity{
				{
					Type:  "CVSS_V3",
					Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				},
			},
			Affected: []affected{
				{
					Package: _package{
						Ecosystem: "go",
						Name:      "something",
					},
					Ranges: []_range{
						{
							Type: "ECOSYSTEM",
							Events: []rangeEvent{
								{
									Introduced: "0.1",
									Fixed:      "0.4",
								},
							},
						},
					},
				},
			},
			Database: json.RawMessage([]byte(`{"severity":"moderate"}`)),
		},
		expectedNormalizedSeverity: claircore.High,
		expectedSeverity:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
}

func TestSeverityParsing(t *testing.T) {
	for _, tt := range severityTestCases {
		t.Run(tt.name, func(t *testing.T) {
			ctx := test.Logging(t)
			ecs := newECS("test")

			log := slog.Default()
			err := ecs.Insert(ctx, log, nil, "go", tt.a)
			if err != nil {
				t.Error("got error Inserting advisory", err)
			}
			if len(ecs.Vulnerability) != 1 {
				t.Errorf("should have one vulnerability but got %d", len(ecs.Vulnerability))
			}
			v := ecs.Vulnerability[0]
			if v.NormalizedSeverity != tt.expectedNormalizedSeverity {
				t.Errorf("expected severity %q but got %q", tt.expectedNormalizedSeverity, v.NormalizedSeverity)
			}
			if v.Severity != tt.expectedSeverity {
				t.Errorf("expected severity %q but got %q", tt.expectedSeverity, v.Severity)
			}
		})
	}
}

func TestInsertLinksAliases(t *testing.T) {
	tests := []struct {
		name string
		adv  advisory
		want string
	}{
		{
			name: "only refs",
			adv: advisory{
				ID: "TEST-1",
				References: []reference{
					{URL: "https://example.com/ref1"},
					{URL: "https://example.com/ref2"},
				},
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "https://example.com/ref1 https://example.com/ref2",
		},
		{
			name: "only aliases single",
			adv: advisory{
				ID:      "TEST-1",
				Aliases: []string{"CVE-2023-0001"},
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "https://osv.dev/vulnerability/CVE-2023-0001",
		},
		{
			name: "only aliases multiple",
			adv: advisory{
				ID:      "TEST-1",
				Aliases: []string{"CVE-2023-0001", "GHSA-xxxx-yyyy"},
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "https://osv.dev/vulnerability/CVE-2023-0001 https://osv.dev/vulnerability/GHSA-xxxx-yyyy",
		},
		{
			name: "refs then aliases",
			adv: advisory{
				ID:         "TEST-1",
				References: []reference{{URL: "https://example.com/ref1"}, {URL: "https://example.com/ref2"}},
				Aliases:    []string{"CVE-2023-0001", "GHSA-xxxx-yyyy"},
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "https://example.com/ref1 https://example.com/ref2 https://osv.dev/vulnerability/CVE-2023-0001 https://osv.dev/vulnerability/GHSA-xxxx-yyyy",
		},
		{
			name: "single ref",
			adv: advisory{
				ID:         "TEST-1",
				References: []reference{{URL: "https://example.com/ref1"}},
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "https://example.com/ref1",
		},
		{
			name: "empty",
			adv: advisory{
				ID: "TEST-1",
				Affected: []affected{{
					Package: _package{Ecosystem: ecosystemGo, Name: "pkg"},
					Ranges:  []_range{{Type: "SEMVER", Events: []rangeEvent{{Introduced: "0"}}}},
				}},
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := test.Logging(t)
			log := slog.Default()
			e := newECS("osv")
			var st stats
			if err := (&e).Insert(ctx, log, &st, "go", &tt.adv); err != nil {
				t.Fatalf("Insert() error: %v", err)
			}
			if len(e.Vulnerability) == 0 {
				t.Fatalf("no vulnerability recorded")
			}
			got := e.Vulnerability[len(e.Vulnerability)-1].Links
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
