package alma

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/quay/claircore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/pkg/ovalutil"
	"github.com/quay/claircore/toolkit/types"
)

func TestParseModules(t *testing.T) {
	t.Parallel()
	u := updater{dist: &claircore.Distribution{DID: "almalinux", VersionID: "8"}}
	f, err := os.Open("testdata/8.xml")
	if err != nil {
		t.Fatal(err)
	}
	vulns, err := u.Parse(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"mariadb": "mariadb:10.3", "mariadb-devel": "mariadb-devel:10.3"}
	for _, v := range vulns {
		if v.Name != "ALSA-2021:1242" || v.FixedInVersion != "3:10.3.28-1.module_el8.3.0+2177+7adc332a" {
			t.Errorf("unexpected advisory %q or fixed version %q", v.Name, v.FixedInVersion)
		}
		if stream, ok := want[v.Package.Name]; ok && v.Package.Module == stream {
			delete(want, v.Package.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing findings for module streams: %v", want)
	}
}

func TestParseRejectsInvalidFeed(t *testing.T) {
	t.Parallel()
	u := updater{dist: &claircore.Distribution{DID: "almalinux", VersionID: "10"}}
	for _, feed := range []string{"<oval_definitions/>", "<oval_definitions>"} {
		if _, err := u.Parse(t.Context(), io.NopCloser(strings.NewReader(feed))); err == nil {
			t.Errorf("invalid feed %q should not replace the advisory snapshot", feed)
		}
	}
}

func TestParseAdvisoryVariations(t *testing.T) {
	t.Parallel()
	feed, err := os.ReadFile("testdata/8.xml")
	if err != nil {
		t.Fatal(err)
	}
	const reference = `<reference ref_id="ALSA-2021:1242" source="ALSA" ref_url="https://errata.almalinux.org/8/ALSA-2021-1242.html"/>`
	withoutReference := strings.Replace(string(feed), reference, "", 1)
	const missingID = `<definition id="oval:org.almalinux.alsa:def:20219999" class="patch">
		<metadata><title>missing an advisory ID</title></metadata>
		<criteria operator="AND"><criterion test_ref="server-evr"/></criteria>
	</definition>`
	for _, tc := range []struct {
		name, xml, wantID string
	}{
		{"ID from title", withoutReference, "ALSA-2021:1242"},
		{"AlmaLinux-specific ID", strings.Replace(withoutReference, "ALSA-2021:1242", "ALSA-2025:A001", 1), "ALSA-2025:A001"},
		{"missing ID is skipped", strings.Replace(withoutReference, "</definitions>", missingID+"</definitions>", 1), "ALSA-2021:1242"},
		{"reference wins over title", strings.Replace(string(feed), "<title>ALSA-2021:1242:", "<title>ALSA-2025:A001:", 1), "ALSA-2021:1242"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := updater{dist: &claircore.Distribution{DID: "almalinux", VersionID: "8"}}
			vulns, err := u.Parse(t.Context(), io.NopCloser(strings.NewReader(tc.xml)))
			if err != nil || len(vulns) == 0 {
				t.Fatalf("expected findings under %s, got %v, error %v", tc.wantID, vulns, err)
			}
			for _, v := range vulns {
				if v.Name != tc.wantID {
					t.Errorf("got advisory %q, want %s", v.Name, tc.wantID)
				}
			}
		})
	}
}

func TestParseWebKit(t *testing.T) {
	t.Parallel()
	feed, err := os.Open("testdata/9.xml")
	if err != nil {
		t.Fatal(err)
	}
	u := updater{dist: &claircore.Distribution{DID: "almalinux", VersionID: "9"}}
	vulns, err := u.Parse(t.Context(), feed)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d WebKit findings, want 1", len(vulns))
	}
	v := vulns[0]
	if v.Name != "ALSA-2025:3713" || v.Package.Name != "webkit2gtk3" || v.Dist.VersionID != "9" ||
		v.FixedInVersion != "0:2.48.1-1.el9_5" {
		t.Fatalf("unexpected WebKit advisory or package: %+v (%+v)", v, v.Package)
	}
}

func TestMatcherFilter(t *testing.T) {
	t.Parallel()
	m := new(Matcher)
	record := &claircore.IndexRecord{
		Package:      &claircore.Package{Kind: types.BinaryPackage, Detector: &claircore.Detector{Name: "dpkg"}},
		Distribution: &claircore.Distribution{DID: "almalinux", VersionID: "8.6"},
	}
	if m.Filter(record) {
		t.Error("dpkg package is eligible for AlmaLinux RPM matching")
	}
	record.Package.Detector.Name = "rpm"
	record.Package.Kind = types.SourcePackage
	if m.Filter(record) {
		t.Error("source package is eligible for AlmaLinux binary matching")
	}
	record.Package.Kind = types.BinaryPackage
	record.Distribution.VersionID = ""
	if m.Filter(record) {
		t.Error("AlmaLinux without a release is eligible for matching")
	}
}

func TestNormalizeSeverity(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]claircore.Severity{
		"Low":        claircore.Low,
		" Moderate ": claircore.Medium,
		"IMPORTANT":  claircore.High,
		"Critical":   claircore.Critical,
		"None":       claircore.Unknown,
	} {
		if got := normalizeSeverity(input); got != want {
			t.Errorf("normalizeSeverity(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestFetchParseAndMatch(t *testing.T) {
	t.Parallel()
	feed, err := os.ReadFile("testdata/10.xml")
	if err != nil {
		t.Fatal(err)
	}
	const etag = `"alsa-10"`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Write(feed)
	}))
	defer server.Close()

	ctx := t.Context()
	set, err := UpdaterSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	updaters := make(map[string]driver.Updater)
	for _, u := range set.Updaters() {
		updaters[u.Name()] = u
	}
	if len(updaters) != 3 || updaters["alma-8"] == nil || updaters["alma-9"] == nil || updaters["alma-10"] == nil {
		t.Fatalf("unexpected updater set: %v", updaters)
	}
	u := updaters["alma-10"]
	err = u.(driver.Configurable).Configure(ctx, func(v any) error {
		cfg := v.(*ovalutil.FetcherConfig)
		cfg.URL, cfg.Compression = server.URL, "none"
		return nil
	}, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	r, fp, err := u.Fetch(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	vulns, err := u.Parse(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d findings, want 1", len(vulns))
	}
	v := vulns[0]
	if v.Name != "ALSA-2025:7500" || v.FixedInVersion != "4:5.40.2-512.1.el10_0" ||
		v.NormalizedSeverity != claircore.High || !strings.Contains(v.Links, "CVE-2024-56406") {
		t.Fatalf("incorrect finding: %+v", v)
	}
	if r, _, err := u.Fetch(ctx, fp); !errors.Is(err, driver.Unchanged) {
		if r != nil {
			r.Close()
		}
		t.Fatalf("conditional GET: got %v, want unchanged", err)
	}

	m := &Matcher{}
	wantConstraints := []driver.MatchConstraint{driver.DistributionDID, driver.PackageModule}
	if got := m.Query(); !slices.Equal(got, wantConstraints) {
		t.Errorf("constraints = %v, want %v", got, wantConstraints)
	}
	for _, tc := range []struct {
		name, distro, version, arch, evr string
		want                             bool
	}{
		{"older RPM", "almalinux", "10.3", "x86_64", "4:5.40.2-512.el10", true},
		{"new minor and v2 RPM", "almalinux", "10.4", "x86_64_v2", "4:5.40.2-512.el10", true},
		{"fixed RPM", "almalinux", "10.3", "x86_64", v.FixedInVersion, false},
		{"newer RPM", "almalinux", "10.3", "x86_64", "4:5.40.2-513.el10", false},
		{"other major", "almalinux", "9.9", "x86_64", "4:5.40.2-512.el10", false},
		{"other architecture", "almalinux", "10.3", "i686", "4:5.40.2-512.el10", false},
		{"other distro", "rocky", "10.3", "x86_64", "4:5.40.2-512.el10", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := &claircore.IndexRecord{
				Package:      &claircore.Package{Name: "perl", Arch: tc.arch, Version: tc.evr, Kind: types.BinaryPackage},
				Distribution: &claircore.Distribution{DID: tc.distro, VersionID: tc.version},
			}
			got, err := m.Vulnerable(t.Context(), record, v)
			if err != nil || got != tc.want {
				t.Errorf("Vulnerable = %v, %v; want %v, nil", got, err, tc.want)
			}
		})
	}
}
