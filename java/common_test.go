package java

import (
	"slices"
	"testing"
	"testing/fstest"

	"github.com/quay/claircore/test"
)

func TestWalkInterestingSBOMNames(t *testing.T) {
	t.Parallel()
	ctx, span := tracer.Start(test.RootContext(t), t.Name())
	defer span.End()
	sys := fstest.MapFS{
		"sbom.cdx.json":    {Data: []byte("x")},
		"sbom.cdx.json.gz": {Data: []byte("x")},
		"sbom.cdx.xml":     {Data: []byte("x")},
		"sbom.cdx.xml.gz":  {Data: []byte("x")},
		"notes.txt":        {Data: []byte("x")},
	}
	seq, errf := walkInteresting(ctx, sys)
	var got []string
	for k, p := range seq {
		if k != fileSBoM {
			t.Errorf("%s: kind %d", p, k)
		}
		got = append(got, p)
	}
	if err := errf(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{
		"sbom.cdx.json",
		"sbom.cdx.json.gz",
		"sbom.cdx.xml",
		"sbom.cdx.xml.gz",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
