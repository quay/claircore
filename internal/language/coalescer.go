package language

import (
	"context"
	"slices"

	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
)

var _ indexer.Coalescer = (*coalescer)(nil)

type coalescer struct{}

func NewCoalescer(_ context.Context) (indexer.Coalescer, error) {
	return &coalescer{}, nil
}

func (c *coalescer) Coalesce(_ context.Context, ls []*indexer.LayerArtifacts) (*claircore.IndexReport, error) {
	ir := &claircore.IndexReport{
		Environments: map[string][]*claircore.Environment{},
		Packages:     map[string]*claircore.Package{},
		Repositories: map[string]*claircore.Repository{},
	}
	// When building an image, a build step may install a package, and a
	// later build step could overwrite that package, for example, npm install
	// over an existing node_modules or rebuilding a Go binary. Overwritten
	// files aren't recorded in whiteout files, so we have to reconcile the
	// correct metadata ourselves.
	//
	// Record the package's metadata as it is in the topmost layer in the
	// manifest (read: the stack of LayerArtifacts). The topmost copy must win
	// rather than the lowest: reporting the lower layer as IntroducedIn lets a
	// whiteout between the two (as left by `rm -rf node_modules && npm
	// install`) delete a package the image still has.
	//
	// Keying on the file path drops packages that were renamed, and
	// dependencies that a rebuilt Go binary no longer has, while keeping
	// everything one file reports, like a binary's deps.
	owner := make(map[string]*indexer.LayerArtifacts)
	top := make(map[string]*indexer.LayerArtifacts)
	for _, l := range slices.Backward(ls) {
		// If we didn't find at least one repo in this layer,
		// there's no point in searching for packages.
		if len(l.Repos) == 0 {
			continue
		}
		rs := make([]string, len(l.Repos))
		for i, r := range l.Repos {
			rs[i] = r.ID
			ir.Repositories[r.ID] = r
		}
		for _, pkg := range l.Pkgs {
			// Without a Filepath there's no way to tell whether a higher layer
			// replaced this package, so keep it.
			if pkg.Filepath != "" {
				if o, ok := owner[pkg.Filepath]; ok && o != l {
					continue
				}
				owner[pkg.Filepath] = l
			}
			// Package IDs are unique on name and version, not location, i.e.,
			// copies of one package at different paths share the same ID.
			// However, the whiteout resolver checks only the Filepath on the
			// stored package, so an environment from any other copy would not
			// be removed when that copy gets whited out. Therefore, record a
			// single environment, from the topmost layer's copy.
			//
			// When one layer holds multiple copies of a package, pick the
			// lowest Filepath so the result doesn't depend on the order the
			// datastore returned the packages in.
			if p, ok := ir.Packages[pkg.ID]; ok {
				if top[pkg.ID] != l || pkg.Filepath >= p.Filepath {
					continue
				}
			}
			top[pkg.ID] = l
			ir.Packages[pkg.ID] = pkg
			ir.Environments[pkg.ID] = []*claircore.Environment{{
				PackageDB:     pkg.PackageDB,
				IntroducedIn:  l.Hash,
				RepositoryIDs: rs,
			}}
		}
	}
	return ir, nil
}
