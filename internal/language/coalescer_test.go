package language

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/whiteout"
)

func TestCoalescer(t *testing.T) {
	t.Parallel()
	ctx := test.Logging(t)
	repoName := "npm"
	coalescer := &coalescer{}
	pkgs := test.GenUniquePackages(6)
	repo := []*claircore.Repository{{
		ID:   "1",
		Name: repoName,
		URI:  "https://www.npmjs.com/",
	}}
	layerArtifacts := []*indexer.LayerArtifacts{
		{
			Hash: test.RandomSHA256Digest(t),
			Pkgs: pkgs[:1],
		},
		{
			Hash: test.RandomSHA256Digest(t),
			Pkgs: pkgs[:2],
		},
		{
			Hash:  test.RandomSHA256Digest(t),
			Pkgs:  pkgs[:3],
			Repos: repo,
		},
		{
			Hash: test.RandomSHA256Digest(t),
			Pkgs: pkgs[:4],
		},
		{
			Hash:  test.RandomSHA256Digest(t),
			Pkgs:  pkgs[:5],
			Repos: repo,
		},
		{
			Hash: test.RandomSHA256Digest(t),
			Pkgs: pkgs,
		},
	}
	ir, err := coalescer.Coalesce(ctx, layerArtifacts)
	if err != nil {
		t.Fatalf("received error from coalesce method: %v", err)
	}
	// Expect 0-5 to have gotten associated with the repository.
	for i := range pkgs[:5] {
		es, ok := ir.Environments[strconv.Itoa(i)]
		if !ok {
			t.Errorf("missing environment for package %d", i)
			continue
		}
		e := es[0]
		if len(e.RepositoryIDs) == 0 {
			t.Error("expected some repositories")
		}
		for _, id := range e.RepositoryIDs {
			r := ir.Repositories[id]
			if got, want := r.Name, repoName; got != want {
				t.Errorf("got: %q, want: %q", got, want)
			}
		}
	}
	if _, ok := ir.Environments[strconv.Itoa(5)]; ok {
		t.Error("expected last package to be excluded (no repo in its layer)")
	}
}

func TestCoalescerLayers(t *testing.T) {
	t.Parallel()
	const (
		semver   = "usr/local/lib/node_modules/npm/node_modules/semver/package.json"
		app      = "usr/local/bin/app"
		sitePkgs = "usr/local/lib/python3.7/site-packages"
	)
	npm := func(id, name, version, path string) *claircore.Package {
		return &claircore.Package{ID: id, Name: name, Version: version, PackageDB: "nodejs:" + path, Filepath: path}
	}
	gomod := func(id, name, version string) *claircore.Package {
		return &claircore.Package{ID: id, Name: name, Version: version, PackageDB: "go:" + app, Filepath: app}
	}
	pypi := func(id, name, version string) *claircore.Package {
		return &claircore.Package{
			ID:        id,
			Name:      name,
			Version:   version,
			PackageDB: "python:" + sitePkgs,
			Filepath:  fmt.Sprintf("%s/%s-%s.dist-info/METADATA", sitePkgs, name, version),
		}
	}

	// Want maps a package ID to its environments, written as
	// "<layer index> <PackageDB>". A nil layer has no repository.
	tt := []struct {
		Name   string
		Layers [][]*claircore.Package
		Want   map[string][]string
	}{
		{
			Name: "Upgrade",
			Layers: [][]*claircore.Package{
				{npm("0", "semver", "7.3.8", semver)},
				{},
				{npm("1", "semver", "7.5.2", semver)},
			},
			Want: map[string][]string{"1": {"2 nodejs:" + semver}},
		},
		{
			Name: "Reinstall",
			Layers: [][]*claircore.Package{
				{npm("0", "semver", "7.3.8", semver)},
				{npm("1", "semver", "7.5.2", semver)},
				{npm("1", "semver", "7.5.2", semver)},
			},
			Want: map[string][]string{"1": {"2 nodejs:" + semver}},
		},
		{
			Name: "Rename",
			Layers: [][]*claircore.Package{
				{npm("0", "old-name", "1.0.0", semver)},
				{npm("1", "semver", "1.0.0", semver)},
			},
			Want: map[string][]string{"1": {"1 nodejs:" + semver}},
		},
		{
			Name: "NoRepository",
			Layers: [][]*claircore.Package{
				{npm("0", "semver", "7.3.8", semver)},
				nil,
			},
			Want: map[string][]string{"0": {"0 nodejs:" + semver}},
		},
		{
			Name: "BinaryDeps",
			Layers: [][]*claircore.Package{
				{
					gomod("0", "stdlib", "1.21.0"),
					gomod("1", "github.com/foo/bar", "v1.2.3"),
					gomod("2", "github.com/baz/qux", "v0.5.0"),
				},
			},
			Want: map[string][]string{
				"0": {"0 go:" + app},
				"1": {"0 go:" + app},
				"2": {"0 go:" + app},
			},
		},
		{
			Name: "RebuiltBinary",
			Layers: [][]*claircore.Package{
				{
					gomod("0", "stdlib", "1.21.0"),
					gomod("1", "github.com/foo/bar", "v1.2.3"),
					gomod("2", "github.com/baz/qux", "v0.5.0"),
				},
				{
					gomod("3", "stdlib", "1.22.0"),
					gomod("4", "github.com/foo/bar", "v1.3.0"),
				},
			},
			Want: map[string][]string{
				"3": {"1 go:" + app},
				"4": {"1 go:" + app},
			},
		},
		{
			Name: "SameLayerVersions",
			Layers: [][]*claircore.Package{
				{pypi("0", "requests", "2.25.1")},
				{
					pypi("1", "requests", "2.28.0"),
					pypi("2", "requests", "2.31.0"),
				},
			},
			Want: map[string][]string{
				"0": {"0 python:" + sitePkgs},
				"1": {"1 python:" + sitePkgs},
				"2": {"1 python:" + sitePkgs},
			},
		},
		{
			Name: "SharedID",
			Layers: [][]*claircore.Package{
				{npm("0", "semver", "7.5.2", semver)},
				{npm("0", "semver", "7.5.2", "app/node_modules/semver/package.json")},
			},
			Want: map[string][]string{"0": {"1 nodejs:app/node_modules/semver/package.json"}},
		},
		{
			Name: "SharedIDSameLayer",
			Layers: [][]*claircore.Package{
				{
					npm("0", "semver", "7.5.2", "b/node_modules/semver/package.json"),
					npm("0", "semver", "7.5.2", "a/node_modules/semver/package.json"),
					npm("0", "semver", "7.5.2", "a/node_modules/semver/package.json"),
				},
			},
			Want: map[string][]string{"0": {"0 nodejs:a/node_modules/semver/package.json"}},
		},
	}
	for _, tc := range tt {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			ctx := test.Logging(t)
			repo := []*claircore.Repository{{ID: "1", Name: "npm", URI: "https://www.npmjs.com/"}}
			layer := make(map[string]int, len(tc.Layers))
			ls := make([]*indexer.LayerArtifacts, len(tc.Layers))
			for i, pkgs := range tc.Layers {
				ls[i] = &indexer.LayerArtifacts{Hash: test.RandomSHA256Digest(t), Pkgs: pkgs}
				if pkgs != nil {
					ls[i].Repos = repo
				}
				layer[ls[i].Hash.String()] = i
			}
			ir, err := (&coalescer{}).Coalesce(ctx, ls)
			if err != nil {
				t.Fatalf("received error from coalesce method: %v", err)
			}
			got := make(map[string][]string, len(ir.Environments))
			for id, envs := range ir.Environments {
				for _, e := range envs {
					got[id] = append(got[id], fmt.Sprintf("%d %s", layer[e.IntroducedIn.String()], e.PackageDB))
				}
			}
			if !cmp.Equal(got, tc.Want) {
				t.Error(cmp.Diff(got, tc.Want))
			}
			for id := range tc.Want {
				if _, ok := ir.Packages[id]; !ok {
					t.Errorf("missing package %s", id)
				}
			}
			if got, want := len(ir.Packages), len(tc.Want); got != want {
				t.Errorf("got %d packages, want %d", got, want)
			}
		})
	}
}

// TestCoalescerWhiteout checks that a package reinstalled after its directory
// was removed survives the whiteout for the earlier copy.
func TestCoalescerWhiteout(t *testing.T) {
	t.Parallel()
	ctx := test.Logging(t)
	const path = "app/node_modules/semver/package.json"
	repo := []*claircore.Repository{{ID: "1", Name: "npm", URI: "https://www.npmjs.com/"}}
	pkg := &claircore.Package{ID: "0", Name: "semver", Version: "7.5.2", PackageDB: "nodejs:" + path, Filepath: path}
	ls := []*indexer.LayerArtifacts{
		{Hash: test.RandomSHA256Digest(t), Pkgs: []*claircore.Package{pkg}, Repos: repo},
		{Hash: test.RandomSHA256Digest(t), Pkgs: []*claircore.Package{pkg}, Repos: repo},
	}
	ir, err := (&coalescer{}).Coalesce(ctx, ls)
	if err != nil {
		t.Fatalf("received error from coalesce method: %v", err)
	}
	// As left by `rm -rf node_modules && npm install` in the second layer.
	ir.Files = map[string]map[string]claircore.FileKind{
		ls[1].Hash.String(): {"app/node_modules/.wh..wh..opq": claircore.FileKindWhiteout},
	}
	layers := []*claircore.Layer{{Hash: ls[0].Hash}, {Hash: ls[1].Hash}}
	ir = (&whiteout.Resolver{}).Resolve(ctx, ir, layers)
	if _, ok := ir.Packages["0"]; !ok {
		t.Error("expected package 0 to survive the whiteout")
	}
}
