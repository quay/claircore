package alma_test

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/quay/claircore"
	"github.com/quay/claircore/alma"
	"github.com/quay/claircore/datastore/postgres"
	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/libindex"
	"github.com/quay/claircore/libvuln"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/pkg/ctxlock/v2"
	"github.com/quay/claircore/pkg/ovalutil"
	"github.com/quay/claircore/rpm"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/test/integration"
	pgtest "github.com/quay/claircore/test/postgres"
)

func TestMain(m *testing.M) {
	var code int
	defer func() { os.Exit(code) }()
	defer integration.DBSetup()()
	code = m.Run()
}

func TestAlmaMatcher(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := postgres.NewMatcherStore(pool)
	locker, err := ctxlock.New(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	set, err := alma.UpdaterSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.RegexFilter("^alma-8$"); err != nil {
		t.Fatal(err)
	}
	feed, err := os.ReadFile("testdata/8-modular.xml")
	if err != nil {
		t.Fatal(err)
	}
	layer, err := os.ReadFile("testdata/8-modular-layer.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	var emptyFeed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/layer" {
			w.Header().Set("Content-Type", "application/vnd.oci.image.layer.v1.tar+gzip")
			w.Write(layer)
			return
		}
		if emptyFeed.Load() {
			w.Header().Set("ETag", `"2"`)
			w.Write([]byte(`<oval_definitions/>`))
			return
		}
		w.Header().Set("ETag", `"1"`)
		w.Write(feed)
	}))
	defer server.Close()
	vuln, err := libvuln.New(ctx, &libvuln.Options{
		Store: store, Locker: locker, Client: server.Client(),
		Matchers: []driver.Matcher{&alma.Matcher{}}, MatcherNames: []string{},
		Updaters: set.Updaters(), UpdaterSets: []string{}, DisableBackgroundUpdates: true,
		UpdaterConfigs: map[string]driver.ConfigUnmarshaler{
			"alma-8": func(v any) error {
				cfg := v.(*ovalutil.FetcherConfig)
				cfg.URL, cfg.Compression = server.URL, "none"
				return nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vuln.Close(ctx)
	if err := vuln.FetchUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	emptyFeed.Store(true)
	if err := vuln.FetchUpdates(ctx); err == nil || !strings.Contains(err.Error(), "no security advisory packages") {
		t.Fatalf("expected empty update to fail, got %v", err)
	}

	indexPool := pgtest.TestIndexerDB(ctx, t)
	indexLock, err := ctxlock.New(ctx, indexPool)
	if err != nil {
		t.Fatal(err)
	}
	arena, err := libindex.CreateRemoteFetchArena(server.Client(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	index, err := libindex.New(ctx, &libindex.Options{
		Store: postgres.NewIndexerStore(indexPool), Locker: indexLock, FetchArena: arena,
		Ecosystems: []*indexer.Ecosystem{rpm.NewEcosystem(ctx)},
	}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer index.Close(ctx)
	layerSum := sha256.Sum256(layer)
	layerHash, err := claircore.NewDigest("sha256", layerSum[:])
	if err != nil {
		t.Fatal(err)
	}
	report, err := index.Index(ctx, &claircore.Manifest{
		Hash:   test.RandomSHA256Digest(t),
		Layers: []*claircore.Layer{{Hash: layerHash, URI: server.URL + "/layer"}},
	})
	if err != nil || !report.Success {
		t.Fatalf("index modular RPM: report %v, error %v", report, err)
	}
	var older *claircore.Package
	for _, pkg := range report.Packages {
		if pkg.Name == "mariadb" {
			older = pkg
			break
		}
	}
	if older == nil || older.Module != "mariadb:10.3" || older.Version != "3:10.3.32-2.module_el8.6.0+2867+72759d2f" {
		t.Fatalf("expected the vendor's modular MariaDB RPM, got %+v", older)
	}

	for _, tc := range []struct{ id, module, version string }{
		{"fixed", "mariadb:10.3", "3:10.3.35-1.module_el8.6.0+3265+230ed96b"},
		{"wrong-stream", "mariadb:10.5", older.Version},
		{"not-modular", "", older.Version},
	} {
		pkg := *older
		pkg.ID, pkg.Module, pkg.Version = tc.id, tc.module, tc.version
		report.Packages[tc.id] = &pkg
		report.Environments[tc.id] = report.Environments[older.ID]
	}
	result, err := vuln.Scan(ctx, report)
	if err != nil {
		t.Fatal(err)
	}
	found := result.PackageVulnerabilities[older.ID]
	if len(result.PackageVulnerabilities) != 1 || len(found) != 1 ||
		result.Vulnerabilities[found[0]].Name != "ALSA-2022:6443" {
		t.Fatalf("expected only the older RPM to match ALSA-2022:6443, got %v", result.PackageVulnerabilities)
	}
}
