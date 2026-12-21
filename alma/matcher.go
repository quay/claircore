package alma

import (
	"context"
	"strings"

	"github.com/quay/claircore"
	"github.com/quay/claircore/internal/rpm"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/toolkit/types"
)

var _ driver.Matcher = (*Matcher)(nil)

// Matcher compares AlmaLinux RPMs with AlmaLinux security advisories.
//
// Index reports do not retain RPM signing-key IDs, so the matcher cannot
// enforce signing-key conditions from AlmaLinux advisories. Enable it only
// for images whose RPMs come from AlmaLinux.
type Matcher struct{}

func (*Matcher) Name() string { return "alma" }

func (*Matcher) Filter(record *claircore.IndexRecord) bool {
	pkg, dist := record.Package, record.Distribution
	if pkg == nil || pkg.Kind != types.BinaryPackage || dist == nil || dist.DID != distroID || dist.VersionID == "" {
		return false
	}
	// Caller-provided reports may omit the detector.
	return pkg.Detector == nil || pkg.Detector.Name == "rpm"
}

// Query selects candidates across AlmaLinux releases. Vulnerable compares the
// major versions because indexed VersionID values retain the minor version.
func (*Matcher) Query() []driver.MatchConstraint {
	return []driver.MatchConstraint{driver.DistributionDID, driver.PackageModule}
}

func (m *Matcher) Vulnerable(ctx context.Context, record *claircore.IndexRecord, vuln *claircore.Vulnerability) (bool, error) {
	if !m.Filter(record) || vuln.Dist == nil || vuln.Dist.DID != distroID {
		return false, nil
	}
	major, _, _ := strings.Cut(record.Distribution.VersionID, ".")
	if major == "" || major != vuln.Dist.VersionID {
		return false, nil
	}
	if record.Package.Kind != vuln.Package.Kind {
		return false, nil
	}
	return rpm.MatchVulnerable(ctx, record, vuln)
}
