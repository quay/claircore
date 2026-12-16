package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
	"unique"

	"github.com/google/uuid"

	"github.com/quay/claircore"
	"github.com/quay/claircore/datastore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/test/integration"
	pgtest "github.com/quay/claircore/test/postgres"
)

func sliceVulnerabilityIter(vulns []*claircore.Vulnerability) datastore.VulnerabilityIter {
	return func(yield func(*claircore.Vulnerability, error) bool) {
		for _, vuln := range vulns {
			if !yield(vuln, nil) {
				return
			}
		}
	}
}

func TestUpdateVulnerabilitiesIterDuplicateHashesAcrossChunks(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	base := &claircore.Vulnerability{
		Updater: t.Name(),
		Name:    "CVE-2026-0001",
		Package: &claircore.Package{Name: "duplicate-pkg"},
	}
	conflictingSelf := claircore.Alias{Space: unique.Make("CVE"), Name: "CVE-2026-conflicting-self"}
	laterSelf := claircore.Alias{Space: unique.Make("CVE"), Name: "CVE-2026-later-self"}
	vulns := []*claircore.Vulnerability{
		{Updater: base.Updater, Name: base.Name, Package: base.Package,
			Aliases: []claircore.Alias{{Space: unique.Make("GHSA"), Name: "GHSA-duplicate-first"}}},
		{Updater: base.Updater, Name: base.Name, Package: base.Package, Self: conflictingSelf,
			Aliases: []claircore.Alias{{Space: unique.Make("GHSA"), Name: "GHSA-duplicate-second"}}},
	}
	for i := range 498 {
		name := fmt.Sprintf("CVE-2026-%04d", i+2)
		vulns = append(vulns, &claircore.Vulnerability{
			Updater: base.Updater,
			Name:    name,
			Package: &claircore.Package{Name: name},
		})
	}
	// The first 500 inputs fill a batch. This same hash arrives in the next batch
	// with a third alias, and should still link to the existing vulnerability.
	vulns = append(vulns, &claircore.Vulnerability{
		Updater: base.Updater,
		Name:    base.Name,
		Package: base.Package,
		Self:    laterSelf,
		Aliases: []claircore.Alias{{Space: unique.Make("GHSA"), Name: "GHSA-duplicate-third"}},
	})

	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns)); err != nil {
		t.Fatalf("UpdateVulnerabilitiesIter: %v", err)
	}

	var vulnCount, aliasCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln WHERE updater = $1 AND name = $2`, t.Name(), base.Name).Scan(&vulnCount); err != nil {
		t.Fatalf("counting duplicate vulnerability rows: %v", err)
	}
	if vulnCount != 1 {
		t.Fatalf("duplicate hash created %d vulnerability rows, want 1", vulnCount)
	}
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM vulnerability_alias va
		JOIN vuln v ON va.vulnerability = v.id
		JOIN alias a ON va.alias = a.id
		WHERE v.updater = $1 AND v.name = $2 AND a.name LIKE 'GHSA-duplicate-%'`, t.Name(), base.Name).Scan(&aliasCount); err != nil {
		t.Fatalf("counting duplicate vulnerability aliases: %v", err)
	}
	if aliasCount != 3 {
		t.Fatalf("duplicate vulnerability has %d aliases, want all 3 aliases from the repeated hashes", aliasCount)
	}
	var selfName string
	if err := pool.QueryRow(ctx, `
		SELECT a.name
		FROM vulnerability_self vs
		JOIN alias a ON vs.self = a.id
		JOIN vuln v ON vs.vulnerability = v.id
		WHERE v.updater = $1 AND v.name = $2`, t.Name(), base.Name).Scan(&selfName); err != nil {
		t.Fatalf("reading duplicate vulnerability self alias: %v", err)
	}
	if selfName != conflictingSelf.Name {
		t.Fatalf("duplicate vulnerability self alias = %q, want first valid value %q", selfName, conflictingSelf.Name)
	}
}

func TestUpdateVulnerabilitiesIterEmptyAndAllSkipped(t *testing.T) {
	integration.NeedDB(t)
	for _, tc := range []struct {
		name       string
		allSkipped bool
	}{
		{name: "empty"},
		{name: "all-skipped", allSkipped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := test.Logging(t)
			pool := pgtest.TestMatcherDB(ctx, t)
			store := NewMatcherStore(pool)
			var vulns []*claircore.Vulnerability
			if tc.allSkipped {
				vulns = []*claircore.Vulnerability{
					{Updater: t.Name(), Name: "missing-package", Self: claircore.Alias{Space: unique.Make("CVE"), Name: "CVE-skipped-self"}},
					{Updater: t.Name(), Name: "empty-package", Package: &claircore.Package{}, Aliases: []claircore.Alias{{Space: unique.Make("GHSA"), Name: "GHSA-skipped-alias"}}},
				}
			}
			ref, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns))
			if err != nil {
				t.Fatalf("UpdateVulnerabilitiesIter: %v", err)
			}
			if ref == uuid.Nil {
				t.Fatal("UpdateVulnerabilitiesIter returned a nil reference")
			}

			var updateCount, latestCount, vulnCount, skippedAliasCount int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM update_operation WHERE updater = $1 AND ref = $2`, t.Name(), ref).Scan(&updateCount); err != nil {
				t.Fatalf("counting update operation: %v", err)
			}
			if err := pool.QueryRow(ctx, `
				SELECT count(*)
				FROM latest_update_operations l
				JOIN update_operation uo ON l.id = uo.id
				WHERE uo.updater = $1 AND uo.ref = $2 AND l.kind = 'vulnerability'`, t.Name(), ref).Scan(&latestCount); err != nil {
				t.Fatalf("counting published update operation: %v", err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln WHERE updater = $1`, t.Name()).Scan(&vulnCount); err != nil {
				t.Fatalf("counting skipped vulnerabilities: %v", err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM alias WHERE name IN ('CVE-skipped-self', 'GHSA-skipped-alias')`).Scan(&skippedAliasCount); err != nil {
				t.Fatalf("counting skipped aliases: %v", err)
			}
			if updateCount != 1 || latestCount != 1 || vulnCount != 0 || skippedAliasCount != 0 {
				t.Fatalf("empty update publication: updates=%d latest=%d vulns=%d skipped aliases=%d, want 1, 1, 0, 0", updateCount, latestCount, vulnCount, skippedAliasCount)
			}
		})
	}
}

func TestUpdateVulnerabilitiesIterReversedOverlappingAliasOrder(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	shared := claircore.Alias{Space: unique.Make("GHSA"), Name: "GHSA-overlap-shared"}
	firstOnly := claircore.Alias{Space: unique.Make("GHSA"), Name: "GHSA-overlap-first"}
	secondOnly := claircore.Alias{Space: unique.Make("GHSA"), Name: "GHSA-overlap-second"}
	first := &claircore.Vulnerability{
		Updater: t.Name(), Name: "CVE-2026-overlap-first", Package: &claircore.Package{Name: "overlap-first"},
		Aliases: []claircore.Alias{shared, firstOnly},
	}
	second := &claircore.Vulnerability{
		Updater: t.Name(), Name: "CVE-2026-overlap-second", Package: &claircore.Package{Name: "overlap-second"},
		Aliases: []claircore.Alias{shared, secondOnly},
	}
	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter([]*claircore.Vulnerability{first, second})); err != nil {
		t.Fatalf("forward UpdateVulnerabilitiesIter: %v", err)
	}

	reversedFirst := *first
	reversedFirst.Aliases = []claircore.Alias{firstOnly, shared}
	reversedSecond := *second
	reversedSecond.Aliases = []claircore.Alias{secondOnly, shared}
	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter([]*claircore.Vulnerability{&reversedSecond, &reversedFirst})); err != nil {
		t.Fatalf("reversed UpdateVulnerabilitiesIter: %v", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT v.name, a.name
		FROM vulnerability_alias va
		JOIN vuln v ON va.vulnerability = v.id
		JOIN alias a ON va.alias = a.id
		WHERE v.updater = $1
		ORDER BY v.name, a.name`, t.Name())
	if err != nil {
		t.Fatalf("querying overlapping aliases: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var vulnName, aliasName string
		if err := rows.Scan(&vulnName, &aliasName); err != nil {
			t.Fatalf("scanning overlapping alias: %v", err)
		}
		got = append(got, vulnName+":"+aliasName)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading overlapping aliases: %v", err)
	}
	want := []string{
		first.Name + ":" + firstOnly.Name,
		first.Name + ":" + shared.Name,
		second.Name + ":" + secondOnly.Name,
		second.Name + ":" + shared.Name,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("overlapping alias links = %v, want %v", got, want)
	}
}

func TestUpdateVulnerabilitiesIterReusedRecord(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	const vulnCount = 3
	var vuln claircore.Vulnerability
	var aliases [1]claircore.Alias
	iter := func(yield func(*claircore.Vulnerability, error) bool) {
		for i := range vulnCount {
			name := fmt.Sprintf("CVE-2026-reused-%d", i)
			vuln.Updater = t.Name()
			vuln.Name = name
			vuln.Package = &claircore.Package{Name: "pkg-" + name}
			aliases[0] = claircore.Alias{Space: unique.Make("GHSA"), Name: "GHSA-" + name}
			vuln.Aliases = aliases[:]
			if !yield(&vuln, nil) {
				return
			}
		}
	}
	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), iter); err != nil {
		t.Fatalf("UpdateVulnerabilitiesIter: %v", err)
	}

	var got int
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM vuln v
		JOIN vulnerability_alias va ON va.vulnerability = v.id
		JOIN alias a ON a.id = va.alias
		WHERE v.updater = $1 AND v.name = 'CVE-2026-reused-1'
			AND v.package_name = 'pkg-CVE-2026-reused-1'
			AND a.name = 'GHSA-CVE-2026-reused-1'`, t.Name()).Scan(&got); err != nil {
		t.Fatalf("querying reused vulnerability record: %v", err)
	}
	if got != 1 {
		t.Fatalf("reused record fields were not captured at yield time: got %d matching links, want 1", got)
	}
}

func TestUpdateVulnerabilitiesIterVersionRanges(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	vulns := []*claircore.Vulnerability{
		{Updater: t.Name(), Name: "CVE-2026-0010", Package: &claircore.Package{Name: "nil-range"}},
		{
			Updater: t.Name(), Name: "CVE-2026-0011", Package: &claircore.Package{Name: "versioned-range"},
			Range: &claircore.Range{
				Lower: claircore.Version{Kind: "semver", V: [10]int32{0, 1, 2}},
				Upper: claircore.Version{Kind: "semver", V: [10]int32{0, 3, 4}},
			},
		},
	}
	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns)); err != nil {
		t.Fatalf("UpdateVulnerabilitiesIter: %v", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT name, version_kind, COALESCE(lower(vulnerable_range)::text, ''), COALESCE(upper(vulnerable_range)::text, ''),
			lower_inc(vulnerable_range), upper_inc(vulnerable_range)
		FROM vuln WHERE updater = $1 ORDER BY name`, t.Name())
	if err != nil {
		t.Fatalf("querying persisted ranges: %v", err)
	}
	defer rows.Close()
	got := make(map[string]struct {
		kind, lower, upper             string
		lowerInclusive, upperInclusive bool
	})
	for rows.Next() {
		var name string
		var r struct {
			kind, lower, upper             string
			lowerInclusive, upperInclusive bool
		}
		if err := rows.Scan(&name, &r.kind, &r.lower, &r.upper, &r.lowerInclusive, &r.upperInclusive); err != nil {
			t.Fatalf("scanning persisted range: %v", err)
		}
		got[name] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading persisted ranges: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(got))
	}
	if r := got["CVE-2026-0010"]; r.kind != "" || r.lower != "" || r.upper != "" || r.lowerInclusive || r.upperInclusive {
		t.Errorf("nil range persisted as %+v, want empty unbounded range", r)
	}
	if r := got["CVE-2026-0011"]; r.kind != "semver" || r.lower != "{0,1,2,0,0,0,0,0,0,0}" || r.upper != "{0,3,4,0,0,0,0,0,0,0}" || !r.lowerInclusive || r.upperInclusive {
		t.Errorf("non-nil range persisted as %+v, want [1.2.0,3.4.0)", r)
	}
}

func TestUpdateVulnerabilitiesIterRollbackAfterIteratorErrorAndRetry(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	const vulnCount = 501
	vulns := genAliasVulns(t.Name(), vulnCount)
	wantErr := errors.New("injected iterator failure")
	failedIter := func(yield func(*claircore.Vulnerability, error) bool) {
		for _, vuln := range vulns {
			if !yield(vuln, nil) {
				return
			}
		}
		yield(nil, wantErr)
	}
	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), failedIter); !errors.Is(err, wantErr) {
		t.Fatalf("UpdateVulnerabilitiesIter error = %v, want %v", err, wantErr)
	}
	var got int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM update_operation WHERE updater = $1`, t.Name()).Scan(&got); err != nil {
		t.Fatalf("counting update operations after rollback: %v", err)
	}
	if got != 0 {
		t.Fatalf("failed update left %d update operations in the database, want 0", got)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln WHERE updater = $1`, t.Name()).Scan(&got); err != nil {
		t.Fatalf("counting vulnerabilities after rollback: %v", err)
	}
	if got != 0 {
		t.Fatalf("failed update left %d vulnerabilities in the database, want 0", got)
	}

	if _, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns)); err != nil {
		t.Fatalf("retry UpdateVulnerabilitiesIter: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln WHERE updater = $1`, t.Name()).Scan(&got); err != nil {
		t.Fatalf("counting vulnerabilities after retry: %v", err)
	}
	if got != vulnCount {
		t.Fatalf("retry stored %d vulnerabilities, want %d", got, vulnCount)
	}
}

func TestDeltaUpdateVulnerabilitiesAssociatesUnchangedAndDeletesRequested(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	initial := []*claircore.Vulnerability{
		{Updater: t.Name(), Name: "CVE-2026-keep", Package: &claircore.Package{Name: "keep"}},
		{Updater: t.Name(), Name: "CVE-2026-replace", Package: &claircore.Package{Name: "replace"}, Severity: "old"},
		{Updater: t.Name(), Name: "CVE-2026-delete", Package: &claircore.Package{Name: "delete"}},
	}
	if _, err := store.UpdateVulnerabilities(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), initial); err != nil {
		t.Fatalf("initial UpdateVulnerabilities: %v", err)
	}
	update := []*claircore.Vulnerability{
		{Updater: t.Name(), Name: "CVE-2026-replace", Package: &claircore.Package{Name: "replace"}, Severity: "new"},
	}
	if _, err := store.DeltaUpdateVulnerabilities(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), update, []string{"CVE-2026-delete"}); err != nil {
		t.Fatalf("DeltaUpdateVulnerabilities: %v", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT v.name, v.severity
		FROM vuln v
		JOIN uo_vuln uv ON uv.vuln = v.id
		JOIN latest_update_operations luo ON luo.id = uv.uo
		WHERE v.updater = $1 ORDER BY v.name, v.severity`, t.Name())
	if err != nil {
		t.Fatalf("querying latest vulnerabilities after delta: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var name, severity string
		if err := rows.Scan(&name, &severity); err != nil {
			t.Fatalf("scanning latest vulnerability: %v", err)
		}
		got = append(got, name+":"+severity)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading latest vulnerabilities: %v", err)
	}
	want := []string{"CVE-2026-keep:", "CVE-2026-replace:new"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("latest vulnerabilities = %v, want %v", got, want)
	}
}

func TestUpdateVulnerabilitiesIterConcurrentSharedAliases(t *testing.T) {
	integration.NeedDB(t)
	testCtx := test.Logging(t)
	pool := pgtest.TestMatcherDB(testCtx, t)
	ctx, cancel := context.WithTimeout(testCtx, 30*time.Second)
	defer cancel()
	store := NewMatcherStore(pool)

	const perUpdater = 12
	const updaterCount = 2
	start := make(chan struct{})
	errCh := make(chan error, updaterCount)
	var wg sync.WaitGroup
	for updater := range updaterCount {
		updater := updater
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("%s-%d", t.Name(), updater)
			shared := claircore.Alias{Space: unique.Make("GHSA"), Name: "GHSA-concurrent-shared"}
			vulns := make([]*claircore.Vulnerability, perUpdater)
			for i := range vulns {
				vulnName := fmt.Sprintf("CVE-2026-%d-%04d", updater, i)
				vulns[i] = &claircore.Vulnerability{
					Updater: name,
					Name:    vulnName,
					Package: &claircore.Package{Name: vulnName},
					Self:    claircore.Alias{Space: unique.Make("CVE"), Name: vulnName},
					Aliases: []claircore.Alias{shared},
				}
			}
			<-start
			_, err := store.UpdateVulnerabilitiesIter(ctx, name, driver.Fingerprint(uuid.New().String()), sliceVulnerabilityIter(vulns))
			errCh <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent UpdateVulnerabilitiesIter: %v", err)
		}
	}

	var namespaceCount, aliasCount, linkCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alias_namespace WHERE namespace = 'GHSA'`).Scan(&namespaceCount); err != nil {
		t.Fatalf("counting shared alias namespaces: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alias WHERE name = 'GHSA-concurrent-shared'`).Scan(&aliasCount); err != nil {
		t.Fatalf("counting shared aliases: %v", err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM vulnerability_alias va
		JOIN vuln v ON v.id = va.vulnerability
		JOIN alias a ON a.id = va.alias
		WHERE v.updater LIKE $1 AND a.name = 'GHSA-concurrent-shared'`, t.Name()+"-%").Scan(&linkCount); err != nil {
		t.Fatalf("counting shared alias links: %v", err)
	}
	if namespaceCount != 1 || aliasCount != 1 || linkCount != updaterCount*perUpdater {
		t.Fatalf("shared aliases: namespaces=%d rows=%d links=%d, want 1, 1, %d", namespaceCount, aliasCount, linkCount, updaterCount*perUpdater)
	}
}
