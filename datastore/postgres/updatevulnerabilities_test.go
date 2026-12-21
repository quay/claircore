package postgres

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"unique"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/quay/claircore"
	"github.com/quay/claircore/datastore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/test/integration"
	pgtest "github.com/quay/claircore/test/postgres"
)

type latestVulnTestCase struct {
	TestName          string
	Updater           string
	VulnCount         int
	FirstOp, SecondOp *op
	Records           []*claircore.IndexRecord
}

type op struct {
	vulns        []*claircore.Vulnerability
	deletedVulns []string
}

func TestGetLatestVulnerabilities(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)

	cases := []latestVulnTestCase{
		{
			TestName:  "test initial op vuln still relevant",
			Updater:   updater,
			VulnCount: 1,
			FirstOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "vi",
						},
					},
				},
			},
			SecondOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-456",
						Package: &claircore.Package{
							Name: "vim",
						},
					},
					{
						Updater: updater,
						Name:    "CVE-789",
						Package: &claircore.Package{
							Name: "nano",
						},
					},
				},
			},
			Records: []*claircore.IndexRecord{
				{
					Package: &claircore.Package{
						Name: "vi",
						Source: &claircore.Package{
							Name:    "vi",
							Version: "v1.0.0",
						},
					},
				},
			},
		},
		{
			TestName:  "test vuln is overwritten not duped",
			Updater:   updater,
			VulnCount: 1,
			FirstOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "grep",
						},
						Severity: "BAD",
					},
					{
						Updater: updater,
						Name:    "CVE-456",
						Package: &claircore.Package{
							Name: "sed",
						},
					},
				},
			},
			SecondOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "grep",
						},
						Severity: "NOT AS BAD AS WE THOUGHT",
					},
				},
			},
			Records: []*claircore.IndexRecord{
				{
					Package: &claircore.Package{
						Name: "grep",
						Source: &claircore.Package{
							Name:    "grep",
							Version: "v1.0.0",
						},
					},
				},
			},
		},
		{
			TestName:  "test multiple vulns from same CVE",
			Updater:   updater,
			VulnCount: 1,
			FirstOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "grep",
						},
						Severity: "BAD",
					},
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "sed",
						},
						Severity: "REALLY BAD",
					},
				},
			},
			SecondOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "grep",
						},
						Severity: "NOT AS BAD AS WE THOUGHT",
					},
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "sed",
						},
						Severity: "FINE",
					},
				},
			},
			Records: []*claircore.IndexRecord{
				{
					Package: &claircore.Package{
						Name: "grep",
						Source: &claircore.Package{
							Name:    "grep",
							Version: "v1.0.0",
						},
					},
				},
			},
		},

		{
			TestName:  "test two vulns same package different uo",
			Updater:   updater,
			VulnCount: 2,
			FirstOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-000",
						Package: &claircore.Package{
							Name: "python3",
						},
					},
				},
			},
			SecondOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-123",
						Package: &claircore.Package{
							Name: "python3",
						},
					},
					{
						Updater: updater,
						Name:    "CVE-456",
						Package: &claircore.Package{
							Name: "python3-crypto",
						},
					},
					{
						Updater: updater,
						Name:    "CVE-789",
						Package: &claircore.Package{
							Name: "python3-urllib3",
						},
					},
				},
			},
			Records: []*claircore.IndexRecord{
				{
					Package: &claircore.Package{
						Name: "python3",
						Source: &claircore.Package{
							Name:    "python3",
							Version: "v1.0.0",
						},
					},
				},
			},
		},
		{
			TestName:  "test deleting vuln",
			Updater:   updater,
			VulnCount: 0,
			FirstOp: &op{
				deletedVulns: []string{},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-000",
						Package: &claircore.Package{
							Name: "jq",
						},
						Self: claircore.Alias{
							Space: unique.Make("CVE"),
							Name:  "000",
						},
					},
				},
			},
			SecondOp: &op{
				deletedVulns: []string{"CVE-000"},
				vulns: []*claircore.Vulnerability{
					{
						Updater: updater,
						Name:    "CVE-456",
						Package: &claircore.Package{
							Name: "jq-libs",
						},
						Self: claircore.Alias{
							Space: unique.Make("CVE"),
							Name:  "456",
						},
					},
					{
						Updater: updater,
						Name:    "CVE-789",
						Package: &claircore.Package{
							Name: "jq-docs",
						},
						Self: claircore.Alias{
							Space: unique.Make("CVE"),
							Name:  "789",
						},
					},
				},
			},
			Records: []*claircore.IndexRecord{
				{
					Package: &claircore.Package{
						Name: "jq",
						Source: &claircore.Package{
							Name:    "jq",
							Version: "v1.0.0",
						},
					},
				},
			},
		},
	}

	// prepare DB
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	// run test cases
	for _, tc := range cases {
		t.Run(tc.TestName, func(t *testing.T) {
			ctx := test.Logging(t, ctx)
			_, err := store.DeltaUpdateVulnerabilities(ctx, tc.Updater, driver.Fingerprint(uuid.New().String()), tc.FirstOp.vulns, tc.FirstOp.deletedVulns)
			if err != nil {
				t.Fatalf("failed to perform update for first op: %v", err)
			}
			_, err = store.DeltaUpdateVulnerabilities(ctx, tc.Updater, driver.Fingerprint(uuid.New().String()), tc.SecondOp.vulns, tc.SecondOp.deletedVulns)
			if err != nil {
				t.Fatalf("failed to perform update for second op: %v", err)
			}

			res, err := store.Get(ctx, tc.Records, datastore.GetOpts{})
			if err != nil {
				t.Fatalf("failed to get vulns: %v", err)
			}
			ct := 0
			for _, vs := range res {
				ct = ct + len(vs)
			}

			if ct != tc.VulnCount {
				t.Fatalf("got %d vulns, want %d", ct, tc.VulnCount)
			}
		})
	}
}

func TestDeltaUpdateVulnerabilitiesSnapshot(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)
	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	finding := func(updater, name, pkg string) *claircore.Vulnerability {
		return &claircore.Vulnerability{
			Updater: updater,
			Name:    name,
			Package: &claircore.Package{Name: pkg},
		}
	}
	old := []*claircore.Vulnerability{
		finding("primary", "changed", "old-a"),
		finding("primary", "changed", "old-b"),
		finding("primary", "retained", "keep"),
	}
	other := finding("secondary", "changed", "other")
	if _, err := store.UpdateVulnerabilities(ctx, other.Updater, "seed", []*claircore.Vulnerability{other}); err != nil {
		t.Fatal(err)
	}
	previous, err := store.UpdateVulnerabilities(ctx, "primary", "seed", old)
	if err != nil {
		t.Fatal(err)
	}

	// Each fixture finding has a distinct package name.
	packages := func(vulns []claircore.Vulnerability) []string {
		var names []string
		for _, v := range vulns {
			names = append(names, v.Package.Name)
		}
		slices.Sort(names)
		return names
	}

	apply := func(name driver.Fingerprint, incoming []*claircore.Vulnerability, deleted, wantSnapshot, wantAdded, wantRemoved []string) {
		t.Helper()
		ref, err := store.DeltaUpdateVulnerabilities(ctx, "primary", name, incoming, deleted)
		if err != nil {
			t.Fatalf("%s delta: %v", name, err)
		}
		rows, err := pool.Query(ctx, `
			SELECT v.package_name
			FROM latest_update_operations AS latest
			JOIN uo_vuln AS uv ON uv.uo = latest.id
			JOIN vuln AS v ON v.id = uv.vuln
			WHERE latest.kind = 'vulnerability'
			ORDER BY v.package_name`)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(wantSnapshot, snapshot); diff != "" {
			t.Errorf("%s latest snapshot (-want +got):\n%s", name, diff)
		}

		updateDiff, err := store.GetUpdateDiff(ctx, previous, ref)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(wantAdded, packages(updateDiff.Added)); diff != "" {
			t.Errorf("%s added findings (-want +got):\n%s", name, diff)
		}
		if diff := cmp.Diff(wantRemoved, packages(updateDiff.Removed)); diff != "" {
			t.Errorf("%s removed findings (-want +got):\n%s", name, diff)
		}
		previous = ref
	}

	replacements := []*claircore.Vulnerability{
		finding("primary", "changed", "new-a"),
		finding("primary", "changed", "new-b"),
	}
	apply("replace", replacements, nil,
		[]string{"keep", "new-a", "new-b", "other"}, []string{"new-a", "new-b"}, []string{"old-a", "old-b"})
	apply("delete", nil, []string{"changed"},
		[]string{"keep", "other"}, nil, []string{"new-a", "new-b"})
	apply("empty", nil, nil, []string{"keep", "other"}, nil, nil)
}

func TestUpdateVulnerabilitiesIterSinglePass(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)

	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	vulns := []*claircore.Vulnerability{
		{
			Updater: t.Name(),
			Name:    "CVE-2024-0001",
			Package: &claircore.Package{Name: "test-pkg"},
			Self:    claircore.Alias{Space: unique.Make("CVE"), Name: "CVE-2024-0001"},
			Aliases: []claircore.Alias{
				{Space: unique.Make("GHSA"), Name: "GHSA-xxxx-yyyy-zzzz"},
			},
		},
		{
			Updater: t.Name(),
			Name:    "CVE-2024-0002",
			Package: &claircore.Package{Name: "test-pkg-2"},
			Self:    claircore.Alias{Space: unique.Make("CVE"), Name: "CVE-2024-0002"},
			Aliases: []claircore.Alias{
				{Space: unique.Make("GHSA"), Name: "GHSA-aaaa-bbbb-cccc"},
			},
		},
	}

	// Single-pass iterator: yields data only on the first call, mimicking
	// jsonblob.RecordIter which streams from a compressed file.
	var once sync.Once
	singlePass := datastore.VulnerabilityIter(func(yield func(*claircore.Vulnerability, error) bool) {
		once.Do(func() {
			for _, v := range vulns {
				if !yield(v, nil) {
					return
				}
			}
		})
	})

	_, err := store.UpdateVulnerabilitiesIter(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), singlePass)
	if err != nil {
		t.Fatalf("UpdateVulnerabilitiesIter: %v", err)
	}

	var vulnCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln WHERE updater = $1`, t.Name()).Scan(&vulnCount); err != nil {
		t.Fatalf("counting vulns: %v", err)
	}
	if vulnCount != len(vulns) {
		t.Fatalf("vuln table has %d rows, want %d; single-pass iterator was likely exhausted before the main insertion loop", vulnCount, len(vulns))
	}

	var aliasCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alias`).Scan(&aliasCount); err != nil {
		t.Fatalf("counting aliases: %v", err)
	}
	if aliasCount == 0 {
		t.Fatal("alias table has 0 rows")
	}
	t.Logf("vuln rows: %d, alias rows: %d", vulnCount, aliasCount)
}

// SharedAliasName is attached to every vulnerability generated by
// genAliasVulns, so it recurs in every flush chunk.
const sharedAliasName = "GHSA-shared-0000-0000"

func genAliasVulns(updater string, n int) []*claircore.Vulnerability {
	shared := claircore.Alias{Space: unique.Make("GHSA"), Name: sharedAliasName}
	vulns := make([]*claircore.Vulnerability, n)
	for i := range vulns {
		name := fmt.Sprintf("CVE-2024-%04d", i)
		vulns[i] = &claircore.Vulnerability{
			Updater: updater,
			Name:    name,
			Package: &claircore.Package{Name: "test-pkg"},
			Self:    claircore.Alias{Space: unique.Make("CVE"), Name: name},
			Aliases: []claircore.Alias{
				shared,
				{Space: unique.Make("GHSA"), Name: "GHSA-" + name},
			},
		}
	}
	return vulns
}

func TestUpdateVulnerabilitiesChunked(t *testing.T) {
	integration.NeedDB(t)
	ctx := test.Logging(t)

	pool := pgtest.TestMatcherDB(ctx, t)
	store := NewMatcherStore(pool)

	// The insert batch flushes every 500 vulnerabilities (two queued queries
	// per vulnerability, flushed at 1000), so 1200 crosses two chunk
	// boundaries and leaves a remainder for the final flush.
	const vulnCt = 1200
	vulns := genAliasVulns(t.Name(), vulnCt)

	if _, err := store.UpdateVulnerabilities(ctx, t.Name(), driver.Fingerprint(uuid.New().String()), vulns); err != nil {
		t.Fatalf("UpdateVulnerabilities: %v", err)
	}

	checks := []struct {
		desc  string
		query string
		want  int
	}{
		{"vuln rows", `SELECT count(*) FROM vuln WHERE updater = $1`, vulnCt},
		{"self links", `SELECT count(*) FROM vulnerability_self s JOIN vuln v ON s.vulnerability = v.id WHERE v.updater = $1`, vulnCt},
		// One shared alias plus one unique alias per vulnerability.
		{"alias links", `SELECT count(*) FROM vulnerability_alias a JOIN vuln v ON a.vulnerability = v.id WHERE v.updater = $1`, 2 * vulnCt},
	}
	for _, c := range checks {
		var got int
		if err := pool.QueryRow(ctx, c.query, t.Name()).Scan(&got); err != nil {
			t.Fatalf("counting %s: %v", c.desc, err)
		}
		if got != c.want {
			t.Errorf("%s: got %d, want %d", c.desc, got, c.want)
		}
	}

	// The shared alias row is created during the first chunk; vulnerabilities
	// in later chunks must still link to it.
	var sharedCt int
	err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM vulnerability_alias va
			JOIN vuln v ON va.vulnerability = v.id
			JOIN alias a ON va.alias = a.id
		WHERE v.updater = $1 AND a.name = $2`, t.Name(), sharedAliasName).Scan(&sharedCt)
	if err != nil {
		t.Fatalf("counting shared alias links: %v", err)
	}
	if sharedCt != vulnCt {
		t.Errorf("shared alias links: got %d, want %d", sharedCt, vulnCt)
	}
}
