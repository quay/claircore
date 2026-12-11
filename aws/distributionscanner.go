package aws

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"regexp"
	"runtime/trace"

	"github.com/quay/claircore"
	"github.com/quay/claircore/indexer"
)

// Amazon Linux keeps a consistent os-release file between
// major releases.
// All tested images on docker hub contained os-release file
//
// ScannerVersion increased to 2 when adding AL2023

const (
	scannerName    = "aws"
	scannerVersion = "2"
	scannerKind    = "distribution"
)

type awsRegex struct {
	release Release
	regexp  *regexp.Regexp
}

var awsRegexes = []awsRegex{
	{
		release: AmazonLinux1,
		regexp:  regexp.MustCompile(`CPE_NAME="cpe:/o:amazon:linux:201.\.0[39]:ga"`),
	},
	{
		release: AmazonLinux2,
		regexp:  regexp.MustCompile(`CPE_NAME="cpe:2.3:o:amazon:amazon_linux:2"`),
	},
	{
		release: AmazonLinux2023,
		regexp:  regexp.MustCompile(`CPE_NAME="cpe:2.3:o:amazon:amazon_linux:2023"`),
	},
}

const osReleasePath = `etc/os-release`

var (
	_ indexer.DistributionScanner = (*DistributionScanner)(nil)
	_ indexer.VersionedScanner    = (*DistributionScanner)(nil)
)

// DistributionScanner attempts to discover if a layer
// displays characteristics of a AWS distribution
type DistributionScanner struct{}

// Name implements scanner.VersionedScanner.
func (*DistributionScanner) Name() string { return scannerName }

// Version implements scanner.VersionedScanner.
func (*DistributionScanner) Version() string { return scannerVersion }

// Kind implements scanner.VersionedScanner.
func (*DistributionScanner) Kind() string { return scannerKind }

// Scan will inspect the layer for an os-release or lsb-release file
// and perform a regex match for keywords indicating the associated AWS release
//
// If neither file is found a (nil,nil) is returned.
// If the files are found but all regexp fail to match an empty slice is returned.
func (ds *DistributionScanner) Scan(ctx context.Context, l *claircore.Layer) ([]*claircore.Distribution, error) {
	ctx, span := tracer.Start(ctx, "DistributionScanner.Scan")
	defer span.End()
	defer trace.StartRegion(ctx, "Scanner.Scan").End()
	log := slog.With("layer", l.Hash.String(), "version", ds.Version())
	log.DebugContext(ctx, "start")
	defer log.DebugContext(ctx, "done")
	sys, err := l.FS()
	if err != nil {
		return nil, err
	}
	b, err := fs.ReadFile(sys, osReleasePath)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		log.DebugContext(ctx, "didn't find an os-release")
		return nil, nil
	default:
		return nil, err
	}

	dist := parse(b)
	if dist != nil {
		return []*claircore.Distribution{dist}, nil
	}
	return []*claircore.Distribution{}, nil
}

// Parse attempts to match all AWS release regexp and returns the associated
// distribution if it exists.
//
// separated into its own method to aid testing.
func parse(b []byte) *claircore.Distribution {
	for _, ur := range awsRegexes {
		if ur.regexp.Match(b) {
			dist := releaseToDist(ur.release)
			return dist
		}
	}
	return nil
}
