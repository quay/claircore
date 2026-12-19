package nodejs

import (
	"context"
	"fmt"
	"strings"

	"github.com/Masterminds/semver"
	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore"
	"github.com/quay/claircore/toolkit/types"
)

const (
	// PURLType is the type of package URL for Node.js packages.
	PURLType = "npm"
)

// GeneratePURL generates a Node.js PURL for a given [claircore.IndexRecord].
// A scoped package's scope goes in the namespace, as the PURL spec asks.
// Examples: pkg:npm/express@4.18.2, pkg:npm/%40babel/traverse@7.23.0
func GeneratePURL(ctx context.Context, ir *claircore.IndexRecord) (packageurl.PackageURL, error) {
	ns, name := splitScope(ir.Package.Name)
	return packageurl.PackageURL{
		Type:      PURLType,
		Namespace: ns,
		Name:      name,
		Version:   ir.Package.Version,
	}, nil
}

// splitScope splits a scoped npm package name ("@scope/name") into its scope
// and name. Unscoped names are returned with an empty scope.
func splitScope(pkg string) (scope, name string) {
	if strings.HasPrefix(pkg, "@") {
		if scope, name, ok := strings.Cut(pkg, "/"); ok {
			return scope, name
		}
	}
	return "", pkg
}

// ParsePURL parses a Node.js PURL into a list of [claircore.IndexRecord]s.
// The matcher needs the NormalizedVersion to be set.
func ParsePURL(ctx context.Context, purl packageurl.PackageURL) ([]*claircore.IndexRecord, error) {
	v, err := semver.NewVersion(purl.Version)
	if err != nil {
		return nil, fmt.Errorf("nodejs: unable to parse version: %w", err)
	}
	name := purl.Name
	// When called via purl.Registry, an empty namespace is turned into "none"
	// for the lookup. Anything else is the package's scope.
	if purl.Namespace != "" && purl.Namespace != "none" {
		name = purl.Namespace + "/" + name
	}
	return []*claircore.IndexRecord{
		{
			Package: &claircore.Package{
				Name:              name,
				Kind:              types.BinaryPackage,
				Version:           v.String(),
				NormalizedVersion: claircore.FromSemver(v),
				Source:            &claircore.Package{},
			},
			Repository: &Repository,
		},
	}, nil
}
