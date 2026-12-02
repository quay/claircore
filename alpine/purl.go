package alpine

import (
	"context"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore"
	"github.com/quay/claircore/toolkit/types"
)

const (
	// PURLType is the type of package URL for Alpine APKs.
	PURLType = "apk"
	// PURLNamespace is the namespace of Alpine APKs.
	PURLNamespace = "alpine"
	// PURLDistroQualifier is the qualifier key for the distribution.
	PURLDistroQualifier = "distro"
)

// GeneratePURL generates a PURL for an Alpine APK package in the format:
// pkg:apk/alpine/<package-name>@<package-version>?arch=<package-arch>&distro=<distro-name>-<distro-version>
func GeneratePURL(ctx context.Context, r *claircore.IndexRecord) (packageurl.PackageURL, error) {
	var distro string
	if r.Distribution != nil {
		distro = r.Distribution.Name + "-" + r.Distribution.Version
	}
	return packageurl.PackageURL{
		Type:      PURLType,
		Namespace: PURLNamespace,
		Name:      r.Package.Name,
		Version:   r.Package.Version,
		Qualifiers: packageurl.QualifiersFromMap(map[string]string{
			"arch":              r.Package.Arch,
			PURLDistroQualifier: distro,
		}),
	}, nil
}

// ParsePURL parses a PURL for an Alpine APK package into a list of IndexRecords.
func ParsePURL(ctx context.Context, purl packageurl.PackageURL) ([]*claircore.IndexRecord, error) {
	d := distoToDistribution(purl.Qualifiers.Map()[PURLDistroQualifier])
	return []*claircore.IndexRecord{
		{
			Package: &claircore.Package{
				Name:    purl.Name,
				Version: purl.Version,
				Kind:    types.BinaryPackage,
				Arch:    purl.Qualifiers.Map()["arch"],
				Source:  &claircore.Package{},
			},
			Distribution: d,
		},
	}, nil
}

// distoToDistribution converts a distro qualifier to a *claircore.Distribution.
// Qualifiers are usually "<name>-<version>" (for example "alpine-3.20" or
// "Alpine Linux-3.18"). A bare version such as "3.20.10" is accepted too:
// only the version segment selects the distribution, and a patch component
// is ignored. An empty or unparseable version returns nil.
// The distro format is discussed here: https://github.com/package-url/purl-spec/issues/423
func distoToDistribution(distro string) *claircore.Distribution {
	// Split into name and version. A qualifier with no hyphen is treated as
	// a bare version.
	_, version, ok := strings.Cut(distro, "-")
	if !ok {
		version = distro
	}
	if version == edgeDist.VersionID {
		return edgeDist
	}
	// There are some cases where the version is 3 parts, but the patch doesn't
	// influence addressability so we can ignore it.
	majStr, rest, ok := strings.Cut(version, ".")
	if !ok {
		return nil
	}
	minStr, _, _ := strings.Cut(rest, ".")
	maj, err := strconv.Atoi(majStr)
	if err != nil {
		return nil
	}
	min, err := strconv.Atoi(minStr)
	if err != nil {
		return nil
	}
	return stableRelease{maj, min}.Distribution()
}
