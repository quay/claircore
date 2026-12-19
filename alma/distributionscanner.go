// Package alma provides AlmaLinux distribution scanning and advisory matching.
package alma

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"runtime/trace"

	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/osrelease"
	"github.com/quay/claircore/toolkit/types/cpe"
)

const distroID = "almalinux"

var _ indexer.DistributionScanner = (*DistributionScanner)(nil)

// DistributionScanner identifies AlmaLinux using os-release.
type DistributionScanner struct{}

func (*DistributionScanner) Name() string    { return "alma" }
func (*DistributionScanner) Version() string { return "1" }
func (*DistributionScanner) Kind() string    { return "distribution" }

func (*DistributionScanner) Scan(ctx context.Context, layer *claircore.Layer) ([]*claircore.Distribution, error) {
	defer trace.StartRegion(ctx, "Scanner.Scan").End()
	sys, err := layer.FS()
	if err != nil {
		return nil, fmt.Errorf("alma: open layer: %w", err)
	}
	dist, err := findDistribution(ctx, sys)
	if err != nil || dist == nil {
		return nil, err
	}
	return []*claircore.Distribution{dist}, nil
}

func findDistribution(ctx context.Context, sys fs.FS) (*claircore.Distribution, error) {
	for _, path := range []string{osrelease.Path, osrelease.FallbackPath} {
		f, err := sys.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("alma: open %s: %w", path, err)
		}
		defer f.Close()
		fields, err := osrelease.Parse(ctx, f)
		if err != nil {
			// A malformed release file is not enough to identify AlmaLinux.
			slog.DebugContext(ctx, "alma: could not parse os-release", "reason", err)
			return nil, ctx.Err()
		}
		if fields["ID"] != distroID {
			return nil, nil
		}
		dist := &claircore.Distribution{
			DID:             distroID,
			Name:            fields["NAME"],
			Version:         fields["VERSION"],
			VersionID:       fields["VERSION_ID"],
			VersionCodeName: fields["VERSION_CODENAME"],
			PrettyName:      fields["PRETTY_NAME"],
		}
		if dist.VersionID == "" {
			slog.DebugContext(ctx, "alma: os-release has no VERSION_ID")
		}
		if value := fields["CPE_NAME"]; value != "" {
			wfn, err := cpe.Unbind(value)
			if err != nil {
				slog.WarnContext(ctx, "alma: invalid os-release CPE", "reason", err)
			} else {
				dist.CPE = wfn
			}
		}
		return dist, nil
	}
	return nil, nil
}
