package nodejs

import (
	"context"
	"testing"

	"github.com/Masterminds/semver"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore"
	"github.com/quay/claircore/toolkit/types"
)

func TestRoundTripIndexRecordNodeJS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name    string
		ir      *claircore.IndexRecord
		wantErr bool
	}{
		{
			name: "express",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "express",
					Version: "4.18.2",
					Kind:    types.BinaryPackage,
					Source:  &claircore.Package{},
				},
				Repository: &Repository,
			},
		},
		{
			name: "lodash",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "lodash",
					Version: "4.17.21",
					Kind:    types.BinaryPackage,
					Source:  &claircore.Package{},
				},
				Repository: &Repository,
			},
		},
		{
			name: "scoped",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "@babel/traverse",
					Version: "7.23.0",
					Kind:    types.BinaryPackage,
					Source:  &claircore.Package{},
				},
				Repository: &Repository,
			},
		},
		{
			name: "bad-version",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "left-pad",
					Version: "not-a-version",
					Kind:    types.BinaryPackage,
					Source:  &claircore.Package{},
				},
				Repository: &Repository,
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Align expected NormalizedVersion with GeneratePURL/ParsePURL behaviour.
			if v, err := semver.NewVersion(tc.ir.Package.Version); err == nil {
				tc.ir.Package.NormalizedVersion = claircore.FromSemver(v)
			}

			p, err := GeneratePURL(ctx, tc.ir)
			if err != nil {
				t.Fatalf("GeneratePURL: %v", err)
			}
			t.Logf("generated PURL: %s", p.String())

			got, err := ParsePURL(ctx, p)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePURL unexpected error: %v", err)
			}
			if diff := cmp.Diff(got, []*claircore.IndexRecord{tc.ir}, purlCmp); diff != "" {
				t.Fatalf("round-trip mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

func TestGeneratePURL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tests := []struct {
		name string
		ir   *claircore.IndexRecord
		want packageurl.PackageURL
	}{
		{
			name: "basic",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "express",
					Version: "4.18.2",
				},
			},
			want: packageurl.PackageURL{
				Type:    PURLType,
				Name:    "express",
				Version: "4.18.2",
			},
		},
		{
			name: "scoped",
			ir: &claircore.IndexRecord{
				Package: &claircore.Package{
					Name:    "@babel/traverse",
					Version: "7.23.0",
				},
			},
			want: packageurl.PackageURL{
				Type:      PURLType,
				Namespace: "@babel",
				Name:      "traverse",
				Version:   "7.23.0",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Ensure NormalizedVersion is set since GeneratePURL uses it.
			if v, err := semver.NewVersion(tc.ir.Package.Version); err == nil {
				tc.ir.Package.NormalizedVersion = claircore.FromSemver(v)
			}
			got, err := GeneratePURL(ctx, tc.ir)
			if err != nil {
				t.Fatalf("GeneratePURL: %v", err)
			}
			t.Logf("generated PURL: %s", got.String())
			if diff := cmp.Diff(got, tc.want); diff != "" {
				t.Fatalf("purl mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

func TestScopedPURLString(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const want = "pkg:npm/%40babel/traverse@7.23.0"

	p, err := GeneratePURL(ctx, &claircore.IndexRecord{
		Package: &claircore.Package{Name: "@babel/traverse", Version: "7.23.0"},
	})
	if err != nil {
		t.Fatalf("GeneratePURL: %v", err)
	}
	if got := p.ToString(); got != want {
		t.Errorf("GeneratePURL: got %q, want %q", got, want)
	}

	for _, in := range []string{want, "pkg:npm/@babel/traverse@7.23.0"} {
		p, err := packageurl.FromString(in)
		if err != nil {
			t.Fatalf("FromString(%q): %v", in, err)
		}
		irs, err := ParsePURL(ctx, p)
		if err != nil {
			t.Fatalf("ParsePURL(%q): %v", in, err)
		}
		if got := irs[0].Package.Name; got != "@babel/traverse" {
			t.Errorf("ParsePURL(%q): got name %q, want %q", in, got, "@babel/traverse")
		}
	}

	// The purl.Registry passes "none" for an empty namespace.
	irs, err := ParsePURL(ctx, packageurl.PackageURL{Type: PURLType, Namespace: "none", Name: "express", Version: "4.18.2"})
	if err != nil {
		t.Fatalf("ParsePURL: %v", err)
	}
	if got := irs[0].Package.Name; got != "express" {
		t.Errorf("ParsePURL with none namespace: got name %q, want %q", got, "express")
	}
}

var purlCmp = cmp.Options{
	// Ignore fields not relevant to PURL round-trip for Node.js.
	cmpopts.IgnoreFields(claircore.Package{}, "PackageDB", "Filepath"),
}
