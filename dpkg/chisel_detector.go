package dpkg

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/textproto"
	"runtime/trace"
	"slices"

	"github.com/klauspost/compress/zstd"

	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/toolkit/types"
)

const (
	chiselName    = "dpkg-chisel"
	chiselKind    = "package"
	chiselVersion = "1"

	dpkgStatusPath     = "var/lib/dpkg/status"
	dpkgInfoDir        = "var/lib/dpkg/info"
	chiselManifestPath = "var/lib/chisel/manifest.wall"
)

var (
	_ indexer.VersionedScanner = (*ChiselDetector)(nil)
	_ indexer.PackageScanner   = (*ChiselDetector)(nil)
)

// ChiselDetector implements [indexer.PackageScanner] for Ubuntu chisel images.
//
// Chisel copies selected files out of Debian packages and records them either
// in a dpkg status file that has no info directory and no Status headers, or
// in a zstd-compressed manifest at var/lib/chisel/manifest.wall. A normal dpkg
// database (status plus info/) is left to [Scanner].
//
// The zero value is ready to use.
type ChiselDetector struct{}

// Name implements [indexer.VersionedScanner].
func (*ChiselDetector) Name() string { return chiselName }

// Version implements [indexer.VersionedScanner].
func (*ChiselDetector) Version() string { return chiselVersion }

// Kind implements [indexer.VersionedScanner].
func (*ChiselDetector) Kind() string { return chiselKind }

// Scan reports packages from a chisel status file, or from a chisel manifest
// when that status file is missing or is not a dpkg database.
//
// A return of (nil, nil) means this layer is not a chisel image this detector
// handles.
func (*ChiselDetector) Scan(ctx context.Context, layer *claircore.Layer) ([]*claircore.Package, error) {
	defer trace.StartRegion(ctx, "ChiselDetector.Scan").End()
	trace.Log(ctx, "layer", layer.Hash.String())
	slog.DebugContext(ctx, "start")
	defer slog.DebugContext(ctx, "done")

	sys, err := layer.FS()
	if err != nil {
		return nil, fmt.Errorf("dpkg-chisel: opening layer failed: %w", err)
	}

	fi, err := fs.Stat(sys, dpkgInfoDir)
	switch {
	case errors.Is(err, nil) && fi.IsDir():
		return nil, nil
	case errors.Is(err, nil), errors.Is(err, fs.ErrNotExist):
	default:
		return nil, fmt.Errorf("dpkg-chisel: %w", err)
	}

	pkgs, err := readChiselStatus(ctx, sys)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, errNotDpkgDB):
		if errors.Is(err, errNotDpkgDB) {
			slog.InfoContext(ctx, "skipping possible database", "reason", err)
		}
	case err != nil:
		return nil, err
	default:
		return pkgs, nil
	}

	pkgs, err = readChiselManifest(ctx, sys)
	if err != nil {
		return nil, err
	}
	return pkgs, nil
}

// readChiselStatus parses var/lib/dpkg/status, treating a missing Status
// header as installed.
func readChiselStatus(ctx context.Context, sys fs.FS) ([]*claircore.Package, error) {
	f, err := sys.Open(dpkgStatusPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	found := newPackages()
	tp := textproto.NewReader(bufio.NewReader(f))
	if err := parseStatus(ctx, found, dpkgStatusPath, tp, true); err != nil {
		if errors.Is(err, errNotDpkgDB) {
			return nil, err
		}
		return nil, fmt.Errorf("dpkg-chisel: parsing %s: %w", dpkgStatusPath, err)
	}

	if len(found.bin) == 0 {
		return nil, nil
	}
	pkgs := make([]*claircore.Package, 0, len(found.bin))
	for _, pkg := range found.bin {
		pkgs = append(pkgs, pkg)
	}
	slices.SortFunc(pkgs, sortpkg)
	return pkgs, nil
}

// chiselManifestPackage is one JSON object from a chisel manifest.
type chiselManifestPackage struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
}

// readChiselManifest reads the zstd NDJSON manifest and returns kind "package"
// entries. The manifest does not record a Debian source package name, so
// Source is the binary package.
func readChiselManifest(ctx context.Context, sys fs.FS) ([]*claircore.Package, error) {
	f, err := sys.Open(chiselManifestPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("dpkg-chisel: opening manifest: %w", err)
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("dpkg-chisel: manifest: %w", err)
	}
	defer zr.Close()

	dec := json.NewDecoder(zr)
	var pkgs []*claircore.Package
	for {
		var entry chiselManifestPackage
		err := dec.Decode(&entry)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("dpkg-chisel: manifest: %w", err)
		}
		if entry.Kind != "package" {
			continue
		}
		if entry.Name == "" || entry.Version == "" || entry.Arch == "" {
			return nil, fmt.Errorf("dpkg-chisel: manifest package missing required fields (name: %q, version: %q, arch: %q)", entry.Name, entry.Version, entry.Arch)
		}
		pkgs = append(pkgs, &claircore.Package{
			Name:      entry.Name,
			Version:   entry.Version,
			Kind:      types.BinaryPackage,
			Arch:      entry.Arch,
			PackageDB: chiselManifestPath,
			Source: &claircore.Package{
				Name:      entry.Name,
				Kind:      types.SourcePackage,
				Version:   entry.Version,
				PackageDB: chiselManifestPath,
			},
		})
	}
	slices.SortFunc(pkgs, sortpkg)
	slog.DebugContext(ctx, "found packages", "count", len(pkgs), "database", chiselManifestPath)
	return pkgs, nil
}
