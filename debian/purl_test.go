package debian

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/quay/claircore"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/toolkit/types"
)

func TestRoundTripIndexRecordDebian(t *testing.T) {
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
					Name:      "bash",
					Version:   "5.1.8-6",
					Arch:      "x86_64",
					Kind:      types.BinaryPackage,
					PackageDB: "deb:/var/lib/dpkg/status",
					Source:    &claircore.Package{},
				},
				Distribution: &claircore.Distribution{
					Name:            "Debian GNU/Linux",
					VersionID:       "11",
					VersionCodeName: "bullseye",
					DID:             "debian",
					Version:         "11 (bullseye)",
					PrettyName:      "Debian GNU/Linux 11 (bullseye)",
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, span := tracer.Start(ctx, t.Name())
			defer span.End()

			p, err := GeneratePURL(ctx, tc.ir)
			if err != nil {
				t.Fatalf("GeneratePURL: %v", err)
			}
			t.Log(p)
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

var purlCmp = cmp.Options{
	// Ignore PackageDB and Filepath as they are not currently used in the matching.
	cmpopts.IgnoreFields(claircore.Package{}, "PackageDB", "Filepath"),
	// The distribution that we can decipher from the PURL only has the fields that
	// are used in the matching; DID, Name and VersionID.
	cmpopts.IgnoreFields(claircore.Distribution{}, "VersionCodeName", "Version", "PrettyName"),
}
