package alpine

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/toolkit/types"
)

func TestRoundTripIndexRecordAlpine(t *testing.T) {
	t.Parallel()
	ctx, span := tracer.Start(test.RootContext(t), t.Name())
	defer span.End()

	tests := []struct {
		name string
		ir   *claircore.IndexRecord
	}{
		{
			name: "basic",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:      "busybox",
					Version:   "1.36.1-r0",
					Arch:      "x86_64",
					Kind:      types.BinaryPackage,
					PackageDB: "apk:/busybox",
					Filepath:  "/bin/busybox",
					Source:    &claircore.Package{},
				},
				Distribution: &claircore.Distribution{
					Name:       "Alpine Linux",
					PrettyName: "Alpine Linux v3.18",
					Version:    "3.18",
					DID:        "alpine",
				},
			},
		},
		{
			name: "edge",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:      "busybox",
					Version:   "1.36.1-r0",
					Arch:      "x86_64",
					Kind:      types.BinaryPackage,
					PackageDB: "apk:/busybox",
					Filepath:  "/bin/busybox",
					Source:    &claircore.Package{},
				},
				Distribution: &claircore.Distribution{
					Name:       "Alpine Linux",
					PrettyName: "Alpine Linux edge",
					Version:    "edge",
					DID:        "alpine",
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, err := GeneratePURL(ctx, tc.ir)
			if err != nil {
				t.Fatalf("GeneratePURL: %v", err)
			}
			got, err := ParsePURL(ctx, p)
			if err != nil {
				t.Fatalf("ParsePURL: %v", err)
			}
			if diff := cmp.Diff([]*claircore.IndexRecord{tc.ir}, got, purlCmp); diff != "" {
				t.Fatalf("round-trip mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParsePURLDistroQualifier(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	pkg := &claircore.Package{
		Name:    "busybox",
		Version: "1.36.1-r31",
		Arch:    "x86_64",
		Kind:    types.BinaryPackage,
		Source:  &claircore.Package{},
	}
	tests := []struct {
		name string
		purl string
		want []*claircore.IndexRecord
	}{
		{
			// Trivy emits a bare version. The patch is not part of the
			// addressable Alpine release, so 3.20.10 is Alpine 3.20.
			name: "plain version",
			purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=3.20.10",
			want: []*claircore.IndexRecord{{
				Package: pkg,
				Distribution: &claircore.Distribution{
					Name:       "Alpine Linux",
					DID:        "alpine",
					VersionID:  "3.20",
					PrettyName: "Alpine Linux v3.20",
				},
			}},
		},
		{
			name: "bare edge",
			purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=edge",
			want: []*claircore.IndexRecord{{
				Package:      pkg,
				Distribution: edgeDist,
			}},
		},
		{
			name: "prefixed version with patch",
			purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=alpine-3.20.10",
			want: []*claircore.IndexRecord{{
				Package: pkg,
				Distribution: &claircore.Distribution{
					Name:       "Alpine Linux",
					DID:        "alpine",
					VersionID:  "3.20",
					PrettyName: "Alpine Linux v3.20",
				},
			}},
		},
		{
			name: "missing version after hyphen",
			purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=alpine-",
			want: []*claircore.IndexRecord{{
				Package: pkg,
			}},
		},
		{
			name: "empty distro",
			purl: "pkg:apk/alpine/busybox@1.36.1-r31?arch=x86_64&distro=",
			want: []*claircore.IndexRecord{{
				Package: pkg,
			}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := packageurl.FromString(tc.purl)
			if err != nil {
				t.Fatalf("FromString: %v", err)
			}
			got, err := ParsePURL(ctx, p)
			if err != nil {
				t.Fatalf("ParsePURL: %v", err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatalf("ParsePURL mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

var purlCmp = cmp.Options{
	// Ignore PackageDB and Filepath as they are not currently used in the matching.
	cmpopts.IgnoreFields(claircore.Package{}, "PackageDB", "Filepath"),
	// The version is what we save when indexing, the versionID is what we parse
	// from the vulnerability database. Neither are used in the matching, the DID,
	// DistributionName, and DistributionPrettyName are used.
	cmpopts.IgnoreFields(claircore.Distribution{}, "VersionID", "Version"),
}
