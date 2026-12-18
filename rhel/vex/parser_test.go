package vex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/klauspost/compress/snappy"
	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore"
	"github.com/quay/claircore/rhel/java"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/toolkit/types"
	"github.com/quay/claircore/toolkit/types/cpe"
	"github.com/quay/claircore/toolkit/types/csaf"
)

func TestComponentPURLToModuleName(t *testing.T) {
	testcases := []struct {
		name string
		in   packageurl.PackageURL
		want string
		err  bool
	}{
		{
			name: "old version",
			in: packageurl.PackageURL{
				Type:      "rpmmod",
				Namespace: "redhat",
				Name:      "postgresql",
				Version:   "13:8060020240903094008:ad008a3a",
			},
			want: "",
		},
		{
			name: "simple",
			in: packageurl.PackageURL{
				Type:      packageurl.TypeRPM,
				Namespace: "redhat",
				Name:      "postgresql-upgrade-devel-debuginfo",
				Version:   "15.8-1.module+el9.4.0+22208+cd6b92ff",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":   "s390x",
					"rpmmod": "postgresql:15:9040020240812115436:rhel9",
				}),
			},
			want: "postgresql:15",
		},
		{
			name: "short version",
			in: packageurl.PackageURL{
				Type:       packageurl.TypeRPM,
				Namespace:  "redhat",
				Name:       "golang-race",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{"rpmmod": "go-toolset:rhel8"}),
			},
			want: "go-toolset:rhel8",
		},
		{
			name: "empty rpmmod",
			in: packageurl.PackageURL{
				Type:       packageurl.TypeRPM,
				Namespace:  "redhat",
				Name:       "golang-race",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{"rpmmod": ""}),
			},
			err: true,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := componentPURLToModuleName(&tc.in)
			if tc.err {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("expected %s but got %s", tc.want, got)
			}
		})
	}
}

func TestWalkRelationships(t *testing.T) {
	testcases := []struct {
		name                                               string
		in                                                 string
		c                                                  *csaf.CSAF
		expectedPkgName, expectedModName, expectedRepoName string
		err                                                bool
	}{
		{
			// When no relationship exists, WalkRelationships returns the productID
			// as the package (permissive behaviour). RHEL's calling code checks for
			// empty repoName and skips such products.
			c: &csaf.CSAF{
				ProductTree: csaf.ProductBranch{},
			},
			in:               "EAP 7.4 log4j async",
			expectedPkgName:  "EAP 7.4 log4j async",
			expectedModName:  "",
			expectedRepoName: "",
			name:             "no_relationship",
			err:              false,
		},
		{
			c: &csaf.CSAF{
				ProductTree: csaf.ProductBranch{
					Relationships: csaf.Relationships{
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "fence-agents-common-0:4.10.0-62.el9_4.3.noarch as a component of Red Hat Enterprise Linux ResilientStorage (v. 9)",
								ID:   "ResilientStorage-9.4.0.Z.MAIN.EUS:fence-agents-common-0:4.10.0-62.el9_4.3.noarch",
							},
							ProductRef:          "fence-agents-common-0:4.10.0-62.el9_4.3.noarch",
							RelatesToProductRef: "ResilientStorage-9.4.0.Z.MAIN.EUS",
						},
					},
				},
			},
			in:               "ResilientStorage-9.4.0.Z.MAIN.EUS:fence-agents-common-0:4.10.0-62.el9_4.3.noarch",
			expectedPkgName:  "fence-agents-common-0:4.10.0-62.el9_4.3.noarch",
			expectedModName:  "",
			expectedRepoName: "ResilientStorage-9.4.0.Z.MAIN.EUS",
			name:             "simple_relationship",
		},
		{
			c: &csaf.CSAF{
				ProductTree: csaf.ProductBranch{
					Relationships: csaf.Relationships{
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "httpd:2.4:8100020240612075645:489197e6 as a component of Red Hat Enterprise Linux AppStream (v. 8)",
								ID:   "AppStream-8.10.0.Z.MAIN.EUS:httpd:2.4:8100020240612075645:489197e6",
							},
							ProductRef:          "httpd:2.4:8100020240612075645:489197e6",
							RelatesToProductRef: "AppStream-8.10.0.Z.MAIN.EUS",
						},
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "httpd-0:2.4.37-65.module+el8.10.0+21982+14717793.aarch64 as a component of httpd:2.4:8100020240612075645:489197e6 as a component of Red Hat Enterprise Linux AppStream (v. 8)",
								ID:   "AppStream-8.10.0.Z.MAIN.EUS:httpd:2.4:8100020240612075645:489197e6:httpd-0:2.4.37-65.module+el8.10.0+21982+14717793.aarch64",
							},
							ProductRef:          "httpd-0:2.4.37-65.module+el8.10.0+21982+14717793.aarch64",
							RelatesToProductRef: "AppStream-8.10.0.Z.MAIN.EUS:httpd:2.4:8100020240612075645:489197e6",
						},
					},
				},
			},
			in:               "AppStream-8.10.0.Z.MAIN.EUS:httpd:2.4:8100020240612075645:489197e6:httpd-0:2.4.37-65.module+el8.10.0+21982+14717793.aarch64",
			expectedPkgName:  "httpd-0:2.4.37-65.module+el8.10.0+21982+14717793.aarch64",
			expectedModName:  "httpd:2.4:8100020240612075645:489197e6",
			expectedRepoName: "AppStream-8.10.0.Z.MAIN.EUS",
			name:             "two_level_relationship",
		},
		{
			c: &csaf.CSAF{
				ProductTree: csaf.ProductBranch{
					Relationships: csaf.Relationships{
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "jmc package as part of cros OS",
								ID:   "J-COMP:JMC",
							},
							ProductRef:          "JMC",
							RelatesToProductRef: "J-COMP",
						},
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "jmc package as part of J mod",
								ID:   "CROS:J-MOD",
							},
							ProductRef:          "J-MOD",
							RelatesToProductRef: "CROS",
						},
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "jmc package as part of J-mod as part of J-COMP as part of cros OS",
								ID:   "CROS:J-MOD:J-COMP:JMC",
							},
							ProductRef:          "J-COMP:JMC",
							RelatesToProductRef: "CROS:J-MOD",
						},
					},
				},
			},
			in:               "CROS:J-MOD:J-COMP:JMC",
			expectedPkgName:  "JMC",
			expectedModName:  "J-MOD",
			expectedRepoName: "CROS",
			name:             "two_times_two_level_relationship",
		},
		{
			c: &csaf.CSAF{
				ProductTree: csaf.ProductBranch{
					Relationships: csaf.Relationships{
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "perl:5.32:8100020240314121426:9fe1d287 as a component of Red Hat Enterprise Linux AppStream (v. 8)",
								ID:   "AppStream-8.10.0.GA:perl:5.32:8100020240314121426:9fe1d287",
							},
							ProductRef:          "perl:5.32:8100020240314121426:9fe1d287",
							RelatesToProductRef: "AppStream-8.10.0.GA",
						},
						csaf.Relationship{
							Category: "default_component_of",
							FullProductName: csaf.Product{
								Name: "perl-Carp-0:1.50-439.module+el8.10.0+21354+3ad137bb.noarch as a component of perl:5.32:8100020240314121426:9fe1d287 as a component of Red Hat Enterprise Linux AppStream (v. 8)",
								ID:   "AppStream-8.10.0.GA:perl:5.32:8100020240314121426:9fe1d287:perl-Carp-0:1.50-439.module+el8.10.0+21354+3ad137bb.noarch",
							},
							ProductRef:          "perl-Carp-0:1.50-439.module+el8.10.0+21354+3ad137bb.noarch",
							RelatesToProductRef: "AppStream-8.10.0.GA:perl:5.32:8100020240314121426:9fe1d287",
						},
					},
				},
			},
			in:               "AppStream-8.10.0.GA:perl:5.32:8100020240314121426:9fe1d287:perl-Carp-0:1.50-439.module+el8.10.0+21354+3ad137bb.noarch",
			expectedPkgName:  "perl-Carp-0:1.50-439.module+el8.10.0+21354+3ad137bb.noarch",
			expectedModName:  "perl:5.32:8100020240314121426:9fe1d287",
			expectedRepoName: "AppStream-8.10.0.GA",
			name:             "perl_module_relationships",
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			pkgName, modName, repoName, err := tc.c.WalkRelationships(tc.in)
			if err != nil && !tc.err {
				t.Errorf("expected no error but got %q", err)
			}
			if pkgName != tc.expectedPkgName {
				t.Errorf("expected %s but got %s", tc.expectedPkgName, pkgName)
			}
			if modName != tc.expectedModName {
				t.Errorf("expected %s but got %s", tc.expectedModName, modName)
			}
			if repoName != tc.expectedRepoName {
				t.Errorf("expected %s but got %s", tc.expectedRepoName, repoName)
			}
		})
	}
}

func TestParseCompare(t *testing.T) {
	t.Parallel()
	url, err := url.Parse(BaseURL)
	if err != nil {
		t.Error(err)
	}

	testcases := []struct {
		name          string
		filename      string
		expectedVulns []*claircore.Vulnerability
	}{
		{
			name:     "cve-2024-24786",
			filename: "testdata/cve-2024-24786-simple.json",
			expectedVulns: []*claircore.Vulnerability{
				{
					Updater:            "rhel-vex",
					Name:               "CVE-2024-24786",
					Description:        "A flaw was found in Golang's protobuf module, where the unmarshal function can enter an infinite loop when processing certain invalid inputs. This issue occurs during unmarshaling into a message that includes a google.protobuf.Any or when the UnmarshalOptions.DiscardUnknown option is enabled. This flaw allows an attacker to craft malicious input tailored to trigger the identified flaw in the unmarshal function. By providing carefully constructed invalid inputs, they could potentially cause the function to enter an infinite loop, resulting in a denial of service condition or other unintended behaviors in the affected system.",
					Issued:             time.Date(2024, time.March, 5, 0, 0, 0, 0, time.UTC),
					Links:              "https://access.redhat.com/security/cve/CVE-2024-24786 https://bugzilla.redhat.com/show_bug.cgi?id=2268046 https://www.cve.org/CVERecord?id=CVE-2024-24786 https://nvd.nist.gov/vuln/detail/CVE-2024-24786 https://go.dev/cl/569356 https://groups.google.com/g/golang-announce/c/ArQ6CDgtEjY/ https://pkg.go.dev/vuln/GO-2024-2611 https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-24786.json",
					Severity:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
					NormalizedSeverity: claircore.Medium,
					Package:            &claircore.Package{Name: "cri-tools", Kind: types.BinaryPackage, Arch: "amd64|x86_64|aarch64"},
					FixedInVersion:     "0:1.29.0-3.1.el9",
					Repo: &claircore.Repository{
						Name: "cpe:2.3:a:redhat:openshift:4.16:*:el9:*:*:*:*:*",
						Key:  "rhel-cpe-repository",
						CPE:  cpe.MustUnbind("cpe:2.3:a:redhat:openshift:4.16:*:el9:*:*:*:*:*"),
					},
					ArchOperation: claircore.OpPatternMatch,
					Self:          claircore.Alias{Space: spaceRedHat, Name: "CVE-2024-24786"},
					Aliases: []claircore.Alias{
						{Space: spaceCVE, Name: "2024-24786"},
						{Space: spaceRHBZ, Name: "2268046"},
						{Space: spaceGo, Name: "2024-2611"},
					},
				},
			},
		},
	}
	u := &Updater{url: url, client: http.DefaultClient}
	opt := cmp.Comparer(func(src, tgt cpe.WFN) bool {
		return cpe.Compare(src, tgt).IsEqual()
	})

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := test.Logging(t)
			f, err := os.Open(tc.filename)
			if err != nil {
				t.Fatalf("failed to open test data file %s: %v", tc.filename, err)
			}

			b, err := io.ReadAll(f)
			if err != nil {
				t.Fatalf("failed to read file bytes: %v", err)
			}
			var bc bytes.Buffer
			err = json.Compact(&bc, b)
			if err != nil {
				t.Fatalf("failed to compact JSON: %v", err)
			}
			bc.WriteByte('\n')
			var buf bytes.Buffer
			sw := snappy.NewBufferedWriter(&buf)
			bLen, err := sw.Write(bc.Bytes())
			if err != nil {
				t.Fatalf("error writing snappy data to buffer: %v", err)
			}
			if bLen != len(bc.Bytes()) {
				t.Errorf("didn't write the correct # of bytes")
			}
			if err = sw.Close(); err != nil {
				t.Errorf("failed to close snappy Writer: %v", err)
			}

			got, _, err := u.DeltaParse(ctx, io.NopCloser(&buf))
			if err != nil {
				t.Fatalf("failed to parse CSAF JSON: %v", err)
			}
			if !cmp.Equal(got, tc.expectedVulns, opt) {
				t.Error(cmp.Diff(got, tc.expectedVulns, opt))
			}
			t.Log(len(got), "vulnerabilities found")
		})
	}
}

func TestParseFixedEntriesWithOptionalScores(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/cve-2024-24786-simple.json")
	if err != nil {
		t.Fatal(err)
	}
	const vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"
	for _, tc := range []struct {
		name       string
		scores     []csaf.Score
		wantVector string
		wantArch   string
		wantImpact claircore.Severity
	}{
		{name: "no scores", wantArch: "amd64|x86_64|aarch64", wantImpact: claircore.Medium},
		{name: "first architecture scored", scores: []csaf.Score{{
			ProductIDs: []string{"9Base-RHOSE-4.16:cri-tools-0:1.29.0-3.1.el9.x86_64"},
			CVSSV3:     &csaf.CVSSV3{VectorString: vector, BaseScore: 5.9},
		}}, wantVector: vector, wantArch: "amd64|x86_64|aarch64", wantImpact: claircore.Medium},
		{name: "malformed vector after valid vector", scores: []csaf.Score{
			{
				ProductIDs: []string{"9Base-RHOSE-4.16:cri-tools-0:1.29.0-3.1.el9.x86_64"},
				CVSSV3:     &csaf.CVSSV3{VectorString: vector, BaseScore: 5.9},
			},
			{
				ProductIDs: []string{"9Base-RHOSE-4.16:cri-tools-0:1.29.0-3.1.el9.aarch64"},
				CVSSV3:     &csaf.CVSSV3{VectorString: "invalid", BaseScore: 5.9},
			},
		}, wantVector: vector, wantArch: "amd64|x86_64|aarch64", wantImpact: claircore.Medium},
		{name: "malformed vector", scores: []csaf.Score{{
			ProductIDs: []string{"9Base-RHOSE-4.16:cri-tools-0:1.29.0-3.1.el9.aarch64"},
			CVSSV3:     &csaf.CVSSV3{VectorString: "invalid", BaseScore: 5.9},
		}}, wantArch: "amd64|x86_64", wantImpact: claircore.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := csaf.Parse(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			doc.Vulnerabilities[0].Scores = tc.scores
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			got, err := NewParser().Parse(test.Logging(t), data)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d vulnerabilities, want 1", len(got))
			}
			v := got[0]
			if v.Package.Name != "cri-tools" || v.Package.Arch != tc.wantArch || v.FixedInVersion != "0:1.29.0-3.1.el9" {
				t.Errorf("unexpected fixed package: %+v, fixed in %q", v.Package, v.FixedInVersion)
			}
			if v.Severity != tc.wantVector || v.NormalizedSeverity != tc.wantImpact {
				t.Errorf("got severity (%q, %v), want (%q, %v)", v.Severity, v.NormalizedSeverity, tc.wantVector, tc.wantImpact)
			}
		})
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	url, err := url.Parse(BaseURL)
	if err != nil {
		t.Error(err)
	}

	testcases := []struct {
		name                 string
		filenames            []string
		expectedVulns        int
		expectedDeleted      int
		expectedAncestry     int
		expectedPackageKinds map[string]types.PackageKind
	}{
		{
			name: "five_advisories_four_deletions",
			filenames: []string{
				"testdata/cve-2023-42670.json",
				"testdata/cve-2023-42669.json",
				"testdata/cve-2023-4154.json",
				"testdata/cve-2023-4091.json",
				"testdata/cve-2023-3961.json",
				"testdata/delete_CVE-2023-0030.json",
				"testdata/delete_CVE-2023-0031.json",
			},
			expectedVulns:   3769,
			expectedDeleted: 4,
		},
		{
			name:            "cve-2022-1705",
			filenames:       []string{"testdata/cve-2022-1705.json"},
			expectedVulns:   1009,
			expectedDeleted: 0,
		},
		{
			name:             "cve-2024-24786",
			filenames:        []string{"testdata/cve-2024-24786.json"},
			expectedVulns:    1337,
			expectedDeleted:  0,
			expectedAncestry: 732,
		},
		{
			name:            "cve-2022-38752",
			filenames:       []string{"testdata/cve-2022-38752.json"},
			expectedVulns:   22,
			expectedDeleted: 0,
		},
		{
			name:            "cve-2024-7348",
			filenames:       []string{"testdata/cve-2024-7348.json"},
			expectedVulns:   910,
			expectedDeleted: 0,
		},
		{
			name:            "cve-2024-24786-new-module-format",
			filenames:       []string{"testdata/cve-2024-24786-1.json"},
			expectedVulns:   2179,
			expectedDeleted: 0,
		},
		{
			name:            "cve-2023-38545",
			filenames:       []string{"testdata/cve-2023-38545.json"},
			expectedVulns:   75,
			expectedDeleted: 0,
		},
		{
			name:            "bad_rpmmod_in_known_affected",
			filenames:       []string{"testdata/cve-2024-24786-bad-rpmmod.json"},
			expectedVulns:   2,
			expectedDeleted: 0,
			expectedPackageKinds: map[string]types.PackageKind{
				"cri-tools": types.BinaryPackage,
				"good-pkg":  types.BinaryPackage,
			},
		},
	}

	u := &Updater{url: url, client: http.DefaultClient}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := test.Logging(t)

			// Build a snappy stream consisting of compacted JSON blobs from each file,
			// newline-separated to simulate JSONL input across multiple files.
			var combined bytes.Buffer
			for _, fn := range tc.filenames {
				f, err := os.Open(fn)
				if err != nil {
					t.Fatalf("failed to open test data file %s: %v", fn, err)
				}
				b, err := io.ReadAll(f)
				_ = f.Close()
				if err != nil {
					t.Fatalf("failed to read file bytes for %s: %v", fn, err)
				}
				var bc bytes.Buffer
				if err := json.Compact(&bc, b); err != nil {
					t.Fatalf("failed to compact JSON for %s: %v", fn, err)
				}
				bc.WriteByte('\n')
				if _, err := combined.Write(bc.Bytes()); err != nil {
					t.Fatalf("failed appending compacted JSON for %s: %v", fn, err)
				}
			}

			var buf bytes.Buffer
			sw := snappy.NewBufferedWriter(&buf)
			if _, err := sw.Write(combined.Bytes()); err != nil {
				t.Fatalf("error writing snappy data to buffer: %v", err)
			}
			if err := sw.Close(); err != nil {
				t.Errorf("failed to close snappy Writer: %v", err)
			}

			vulns, deleted, err := u.DeltaParse(ctx, io.NopCloser(&buf))
			if err != nil {
				t.Fatalf("failed to parse CSAF JSON: %v", err)
			}
			if len(vulns) != tc.expectedVulns {
				t.Errorf("expected %d vulns but got %d", tc.expectedVulns, len(vulns))
			}
			if len(deleted) != tc.expectedDeleted {
				t.Fatalf("expected %d deleted but got %d", tc.expectedDeleted, len(deleted))
			}
			for name, wantKind := range tc.expectedPackageKinds {
				var found bool
				for _, v := range vulns {
					if v.Package == nil || v.Package.Name != name {
						continue
					}
					found = true
					if v.Package.Kind != wantKind {
						t.Errorf("%s Package.Kind: got %q, want %q", name, v.Package.Kind, wantKind)
					}
				}
				if !found {
					t.Errorf("missing vulnerability record for package %q", name)
				}
			}
			if tc.expectedAncestry > 0 {
				var ancestryCount int
				for _, v := range vulns {
					if v.Package.Kind != types.AncestryPackage {
						continue
					}
					ancestryCount++
					if !v.Invert {
						t.Errorf("ancestry vuln %q: expected Invert=true", v.Name)
					}
					if v.Range == nil {
						t.Errorf("ancestry vuln %q: expected Range to be set", v.Name)
					}
				}
				if ancestryCount != tc.expectedAncestry {
					t.Errorf("expected %d ancestry vulns but got %d", tc.expectedAncestry, ancestryCount)
				}
			}
			for _, v := range vulns {
				if v.Invert && v.Package != nil && v.Package.Kind != types.AncestryPackage {
					t.Errorf("RPM known_not_affected should be skipped, got invert vuln for %q kind %q", v.Package.Name, v.Package.Kind)
				}
			}
		})
	}
}

func TestParseKnownAffectedRPMKind(t *testing.T) {
	t.Parallel()
	// Red Hat identifies source RPMs with arch=src; an omitted arch covers
	// binary RPMs across architectures. The upstream qualifier names the source
	// package without changing the binary package's identity.
	// https://github.com/RedHatProductSecurity/security-data-guidelines/blob/main/docs/purl.md#identifying-rpm-packages
	tests := []struct {
		name     string
		purl     string
		wantName string
		wantKind types.PackageKind
	}{
		{
			name:     "binary without arch",
			purl:     "pkg:rpm/redhat/python3-pip-wheel",
			wantName: "python3-pip-wheel",
			wantKind: types.BinaryPackage,
		},
		{
			name:     "binary with upstream",
			purl:     "pkg:rpm/redhat/python3-pip-wheel?upstream=python-pip",
			wantName: "python3-pip-wheel",
			wantKind: types.BinaryPackage,
		},
		{
			name:     "binary noarch",
			purl:     "pkg:rpm/redhat/python3-pip-wheel?arch=noarch",
			wantName: "python3-pip-wheel",
			wantKind: types.BinaryPackage,
		},
		{
			name:     "source src",
			purl:     "pkg:rpm/redhat/python-pip?arch=src",
			wantName: "python-pip",
			wantKind: types.SourcePackage,
		},
		{
			name:     "source nosrc",
			purl:     "pkg:rpm/redhat/python-pip?arch=nosrc",
			wantName: "python-pip",
			wantKind: types.SourcePackage,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// This reduced document exercises the public parser without fetching
			// a live feed. Its only vulnerability status is known_affected.
			doc := fmt.Sprintf(`{
				"document": {
					"category": "csaf_vex",
					"csaf_version": "2.0",
					"tracking": {"id": "CVE-2026-13346", "status": "final", "version": "1"}
				},
				"product_tree": {
					"branches": [
						{
							"category": "product_version",
							"name": "RPM component",
							"product": {
								"name": "RPM component",
								"product_id": "component",
								"product_identification_helper": {"purl": %q}
							}
						},
						{
							"category": "product_name",
							"name": "Red Hat Enterprise Linux 10",
							"product": {
								"name": "Red Hat Enterprise Linux 10",
								"product_id": "rhel10",
								"product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:10"}
							}
						}
					],
					"relationships": [{
						"category": "default_component_of",
						"full_product_name": {"name": "RPM component in RHEL 10", "product_id": "rhel10:component"},
						"product_reference": "component",
						"relates_to_product_reference": "rhel10"
					}]
				},
				"vulnerabilities": [{
					"cve": "CVE-2026-13346",
					"product_status": {"known_affected": ["rhel10:component"]}
				}]
			}`, tc.purl)
			vulns, err := NewParser().Parse(test.Logging(t), []byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if len(vulns) != 1 {
				t.Fatalf("got %d vulnerability records, want 1", len(vulns))
			}
			pkg := vulns[0].Package
			if pkg == nil {
				t.Fatal("missing vulnerability package")
			}
			if pkg.Name != tc.wantName {
				t.Errorf("Package.Name: got %q, want %q", pkg.Name, tc.wantName)
			}
			if pkg.Kind != tc.wantKind {
				t.Errorf("Package.Kind: got %q, want %q", pkg.Kind, tc.wantKind)
			}
		})
	}
}

func TestParseMaven(t *testing.T) {
	ctx := test.Logging(t)
	b, err := os.ReadFile("testdata/cve-2026-maven.json")
	if err != nil {
		t.Fatal(err)
	}
	vulns, err := NewParser().Parse(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	quarkus := cpe.MustUnbind("cpe:/a:redhat:quarkus:3.33")
	eap := cpe.MustUnbind("cpe:/a:redhat:jboss_enterprise_application_platform:8")

	var sawFixed, sawAffected bool
	for _, v := range vulns {
		if v.Package == nil {
			t.Fatalf("missing package: %+v", v)
		}
		if v.Package.Kind != types.BinaryPackage {
			t.Errorf("%s kind: got %s, want binary", v.Package.Name, v.Package.Kind)
		}
		if v.Repo == nil || v.Repo.Key != java.RepositoryKey {
			t.Errorf("%s repo: %+v", v.Package.Name, v.Repo)
		}
		if v.Package.Arch != "" {
			t.Errorf("%s arch: got %q", v.Package.Name, v.Package.Arch)
		}
		switch {
		case v.Package.Name == "io.netty:netty-codec" && v.FixedInVersion == "4.1.115.Final-redhat-00002":
			sawFixed = true
			if v.Repo.Name != quarkus.String() {
				t.Errorf("fixed repo name: got %q, want %q", v.Repo.Name, quarkus.String())
			}
		case v.Package.Name == "io.netty:netty-codec" && v.FixedInVersion == "":
			sawAffected = true
			if v.Repo.Name != eap.String() {
				t.Errorf("affected repo name: got %q, want %q", v.Repo.Name, eap.String())
			}
		default:
			t.Errorf("unexpected vulnerability %s %s %q", v.Name, v.Package.Name, v.FixedInVersion)
		}
	}
	if !sawFixed || !sawAffected {
		t.Fatalf("missing maven rows: fixed=%v affected=%v (%d vulns)", sawFixed, sawAffected, len(vulns))
	}
}

func TestExtractVersion(t *testing.T) {
	testcases := []struct {
		name        string
		purl        packageurl.PackageURL
		expectedErr bool
		want        string
	}{
		{
			name: "rpm_with_epoch",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeRPM,
				Namespace: "redhat",
				Name:      "buildah-debugsource",
				Version:   "1.24.6-5.module+el8.8.0+18083+cd85596b",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":  "ppc64le",
					"epoch": "1",
				}),
			},
			want: "1:1.24.6-5.module+el8.8.0+18083+cd85596b",
		},
		{
			name: "rpm_without_epoch",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeRPM,
				Namespace: "redhat",
				Name:      "buildah-debugsource",
				Version:   "1.24.6-5.module+el8.8.0+18083+cd85596b",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch": "ppc64le",
				}),
			},
			want: "0:1.24.6-5.module+el8.8.0+18083+cd85596b",
		},
		{
			name: "oci_with_tag",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":           "ppc64le",
					"repository_url": "registry.redhat.io/rhceph/keepalived-rhel9",
					"tag":            "2.2.4-3",
				}),
			},
			want: "2.2.4-3",
		},
		{
			name: "oci_without_tag",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":           "ppc64le",
					"repository_url": "registry.redhat.io/rhceph/keepalived-rhel9",
				}),
			},
			expectedErr: true,
		},

		{
			name: "maven_version",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeMaven,
				Namespace: "io.netty",
				Name:      "netty-codec",
				Version:   "4.1.115.Final-redhat-00002",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"repository_url": "https://maven.repository.redhat.com/ga/",
					"type":           "jar",
				}),
			},
			want: "4.1.115.Final-redhat-00002",
		},
		{
			name: "maven_without_version",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeMaven,
				Namespace: "io.netty",
				Name:      "netty-codec",
			},
			want: "",
		},
		{
			name: "unsupported_type",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeApk,
				Namespace: "",
				Name:      "nice APK",
				Version:   "v1.1.1",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch": "ppc64le",
				}),
			},
			expectedErr: true,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := extractFixedInVersion(&tc.purl)
			if !errors.Is(err, nil) && !tc.expectedErr {
				t.Fatalf("expected no err but got %v", err)
			}
			if errors.Is(err, nil) && tc.expectedErr {
				t.Fatal("expected err but got none")
			}
			if v != tc.want {
				t.Fatalf("expected version %v but got %v", tc.want, v)
			}
		})
	}
}

func TestExtractPackageName(t *testing.T) {
	testcases := []struct {
		name        string
		purl        packageurl.PackageURL
		expectedErr bool
		want        string
	}{
		{
			name: "rpm_simple",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeRPM,
				Namespace: "redhat",
				Name:      "buildah-debugsource",
				Version:   "1.24.6-5.module+el8.8.0+18083+cd85596b",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":  "ppc64le",
					"epoch": "1",
				}),
			},
			want: "buildah-debugsource",
		},
		{
			name: "oci_with_repository_url",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":           "ppc64le",
					"repository_url": "registry.redhat.io/rhceph/keepalived-rhel9",
					"tag":            "2.2.4-3",
				}),
			},
			want: "rhceph/keepalived-rhel9",
		},
		{
			name: "oci_without_repository_url",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch": "ppc64le",
				}),
			},
			want: "keepalived-rhel9",
		},
		{
			name: "oci_invalid_repository_url",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":           "ppc64le",
					"repository_url": "registry.redhat.iorhcephkeepalived-rhel9",
				}),
			},
			expectedErr: true,
		},
		{
			name: "repository_url_with_namespace",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeOCI,
				Namespace: "something",
				Name:      "keepalived-rhel9",
				Version:   "sha256:36abd2b22ebabea813c5afde35b0b80a200056f811267e89f0270da9155b1a22",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch":           "ppc64le",
					"repository_url": "registry.redhat.io/rhceph/keepalived-rhel9",
				}),
			},
			want: "something/keepalived-rhel9",
		},
		{
			name: "maven_namespace",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeMaven,
				Namespace: "io.netty",
				Name:      "netty-codec",
				Version:   "4.1.115.Final-redhat-00002",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"repository_url": "https://maven.repository.redhat.com/ga/",
					"type":           "jar",
				}),
			},
			want: "io.netty:netty-codec",
		},
		{
			name: "maven_without_namespace",
			purl: packageurl.PackageURL{
				Type: packageurl.TypeMaven,
				Name: "netty-codec",
			},
			want: "netty-codec",
		},
		{
			name: "unsupported_type",
			purl: packageurl.PackageURL{
				Type:      packageurl.TypeApk,
				Namespace: "",
				Name:      "nice APK",
				Version:   "v1.1.1",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{
					"arch": "ppc64le",
				}),
			},
			expectedErr: true,
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := extractPackageName(&tc.purl)
			if !errors.Is(err, nil) && !tc.expectedErr {
				t.Fatalf("expected no err but got %v", err)
			}
			if errors.Is(err, nil) && tc.expectedErr {
				t.Fatal("expected err but got none")
			}
			if v != tc.want {
				t.Fatalf("expected name %v but got %v", tc.want, v)
			}
		})
	}
}

func TestCheckKernelPackage(t *testing.T) {
	testcases := []struct {
		name   string
		ignore bool
		want   bool
	}{
		{name: "glibc", want: true},
		{name: "openssl-libs", want: true},
		{name: "kernel", want: true},
		{name: "kernel-core", want: true},
		{name: "kernel-modules", want: true},
		{name: "kernel-modules-core", want: true},
		{name: "kernel-modules-extra", want: true},
		{name: "kernel-uki-virt", want: true},
		{name: "kernel-uki-virt-addons", want: true},
		{name: "kernel-rt", want: true},
		{name: "kernel-rt-core", want: true},
		{name: "kernel-rt-modules", want: true},
		{name: "kernel-64k", want: true},
		{name: "kernel-64k-core", want: true},
		{name: "kernel-rt-64k", want: true},
		{name: "kernel-rt-64k-modules-extra", want: true},
		{name: "kernel-devel", want: false},
		{name: "kernel-headers", want: false},
		{name: "kernel-doc", want: false},
		{name: "kernel-debuginfo", want: false},
		{name: "kernel-tools", want: false},
		{name: "kernel", ignore: true, want: false},
		{name: "kernel-core", ignore: true, want: false},
		{name: "kernel-rt", ignore: true, want: false},
		{name: "glibc", ignore: true, want: true},
	}
	for _, tc := range testcases {
		name := tc.name
		if tc.ignore {
			name += "/ignore"
		}
		t.Run(name, func(t *testing.T) {
			c := &creator{ignoreKernelPackages: tc.ignore}
			if got := c.checkKernelPackage(tc.name); got != tc.want {
				t.Fatalf("checkKernelPackage(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestCreatorDocLink(t *testing.T) {
	const name = "CVE-2023-4911"
	defaultURL := BaseURL + "2023/cve-2023-4911.json"
	legacyBase, err := url.Parse("https://security.access.redhat.com/data/csaf/v2/vex/")
	if err != nil {
		t.Fatal(err)
	}
	legacyURL := "https://security.access.redhat.com/data/csaf/v2/vex/2023/cve-2023-4911.json"

	t.Run("constructs from default base when self missing", func(t *testing.T) {
		doc := &csaf.CSAF{}
		doc.Document.Tracking.ID = name
		c := NewParser().creator(name, doc)
		if c.docLink != defaultURL {
			t.Fatalf("got docLink %q, want %q", c.docLink, defaultURL)
		}
	})

	t.Run("constructs from configured base when self missing", func(t *testing.T) {
		doc := &csaf.CSAF{}
		doc.Document.Tracking.ID = name
		c := NewParser(WithBaseURL(legacyBase)).creator(name, doc)
		if c.docLink != legacyURL {
			t.Fatalf("got docLink %q, want %q", c.docLink, legacyURL)
		}
	})

	t.Run("prefers document self reference", func(t *testing.T) {
		doc := &csaf.CSAF{}
		doc.Document.Tracking.ID = name
		doc.Document.References = []csaf.Reference{{
			Category: "self",
			URL:      legacyURL,
		}}
		c := NewParser().creator(name, doc)
		if c.docLink != legacyURL {
			t.Fatalf("got docLink %q, want %q", c.docLink, legacyURL)
		}
	})

	t.Run("empty when base nil and self missing", func(t *testing.T) {
		doc := &csaf.CSAF{}
		doc.Document.Tracking.ID = name
		c := NewParser(WithBaseURL(nil)).creator(name, doc)
		if c.docLink != "" {
			t.Fatalf("got docLink %q, want empty", c.docLink)
		}
	})
}

func TestDocLinkFromBase(t *testing.T) {
	t.Parallel()
	base, err := url.Parse(BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		id   string
		want string
	}{
		{
			name: "cve",
			id:   "CVE-2023-4911",
			want: BaseURL + "2023/cve-2023-4911.json",
		},
		{
			name: "non-cve",
			id:   "RHSA-2023:1234",
			want: "",
		},
		{
			name: "empty",
			id:   "",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := docLinkFromBase(base, tc.id)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if got := docLinkFromBase(nil, "CVE-2023-4911"); got != "" {
		t.Fatalf("nil base: got %q, want empty", got)
	}
}

func TestExtractArch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		purl packageurl.PackageURL
		want string
	}{
		{
			name: "no arch",
			purl: packageurl.PackageURL{Type: packageurl.TypeRPM, Namespace: "redhat", Name: "binutils", Version: "2.45.1-5.1.hum1"},
			want: "",
		},
		{
			name: "x86_64",
			purl: packageurl.PackageURL{
				Type: packageurl.TypeRPM, Namespace: "redhat", Name: "binutils", Version: "2.45.1-5.1.hum1",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{"arch": "x86_64"}),
			},
			want: "amd64|x86_64",
		},
		{
			name: "aarch64",
			purl: packageurl.PackageURL{
				Type: packageurl.TypeRPM, Namespace: "redhat", Name: "binutils", Version: "2.45.1-5.1.hum1",
				Qualifiers: packageurl.QualifiersFromMap(map[string]string{"arch": "aarch64"}),
			},
			want: "aarch64",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractArch(&tc.purl)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsSourceArch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		arch string
		want bool
	}{
		{name: "empty", arch: "", want: false},
		{name: "x86_64", arch: "x86_64", want: false},
		{name: "src", arch: "src", want: true},
		{name: "nosrc", arch: "nosrc", want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &packageurl.PackageURL{Type: packageurl.TypeRPM, Name: "binutils"}
			if tc.arch != "" {
				p.Qualifiers = packageurl.QualifiersFromMap(map[string]string{"arch": tc.arch})
			}
			if got := isSourceArch(p); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
