package aws

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/quay/claircore/test"
)

func TestDistributionScanner(t *testing.T) {
	t.Parallel()
	ctx, span := tracer.Start(test.RootContext(t), t.Name())
	defer span.End()
	table := []struct {
		name           string
		release        Release
		osRelease      []byte
		prettyDistName string
		fixture        string
	}{
		{
			name:           "AL1",
			release:        AmazonLinux1,
			prettyDistName: "Amazon Linux AMI 2018.03",
			fixture:        `distribution/1v201609.txt`,
		},
		{
			name:           "AL1",
			release:        AmazonLinux1,
			prettyDistName: "Amazon Linux AMI 2018.03",
			fixture:        `distribution/1v201703.txt`,
		},
		{
			name:           "AL1",
			release:        AmazonLinux1,
			prettyDistName: "Amazon Linux AMI 2018.03",
			fixture:        `distribution/1v201709.txt`,
		},
		{
			name:           "AL1",
			release:        AmazonLinux1,
			prettyDistName: "Amazon Linux AMI 2018.03",
			fixture:        `distribution/1v201803.txt`,
		},
		{
			name:           "AL2",
			release:        AmazonLinux2,
			prettyDistName: "Amazon Linux 2",
			fixture:        `distribution/2.txt`,
		},
		{
			name:           "AL2023",
			release:        AmazonLinux2023,
			prettyDistName: "Amazon Linux 2023",
			fixture:        `distribution/2023.txt`,
		},
	}
	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			_, span := tracer.Start(ctx, t.Name())
			defer span.End()
			b := loadFixture(t, ctx, tt.fixture)
			dist := parse(b)
			cmpDist := releaseToDist(tt.release)
			if !cmp.Equal(dist, cmpDist) {
				t.Fatalf("%v", cmp.Diff(dist, cmpDist))
			}
			if !cmp.Equal(cmpDist.PrettyName, tt.prettyDistName) {
				t.Fatalf("%v", cmp.Diff(tt.prettyDistName, cmpDist.PrettyName))
			}
		})
	}
}

func loadFixture(t *testing.T, ctx context.Context, name string) *bytes.Buffer {
	_, span := tracer.Start(ctx, "loadFixture")
	defer span.End()
	b, err := os.ReadFile(filepath.Join(`testdata`, name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewBuffer(b)
}
