package postgres

import (
	"testing"

	"github.com/google/uuid"

	"github.com/quay/claircore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/test/integration"
	pgtest "github.com/quay/claircore/test/postgres"
)

func BenchmarkUpdateVulnerabilitiesIter(b *testing.B) {
	// Run with -benchtime=1x so cold cases measure a single insertion.
	for _, tc := range []struct {
		name      string
		count     int
		unchanged bool
	}{
		{name: "SmallCold", count: 100},
		{name: "LargeCold", count: 100_000},
		{name: "LargeMostlyUnchanged", count: 100_000, unchanged: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			integration.NeedDB(b)
			ctx := test.Logging(b)
			store := NewMatcherStore(pgtest.TestMatcherDB(ctx, b))
			updater := b.Name()
			vulns := genAliasVulns(updater, tc.count)
			if tc.unchanged {
				if _, err := store.UpdateVulnerabilitiesIter(ctx, updater, driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns)); err != nil {
					b.Fatalf("seeding unchanged vulnerabilities: %v", err)
				}
				vulns = changeOnePercent(vulns)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := store.UpdateVulnerabilitiesIter(ctx, updater, driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns)); err != nil {
					b.Fatalf("UpdateVulnerabilitiesIter: %v", err)
				}
			}
		})
	}
}

func changeOnePercent(vulns []*claircore.Vulnerability) []*claircore.Vulnerability {
	updated := append([]*claircore.Vulnerability(nil), vulns...)
	for i := 0; i < len(updated); i += 100 {
		vuln := *updated[i]
		pkg := *vuln.Package
		vuln.Name += "-updated"
		pkg.Name += "-updated"
		vuln.Package = &pkg
		updated[i] = &vuln
	}
	return updated
}
