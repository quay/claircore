package dpkg

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/klauspost/compress/zstd"

	"github.com/quay/claircore"
	"github.com/quay/claircore/test"
	"github.com/quay/claircore/toolkit/types"
)

func TestChiselDetector(t *testing.T) {
	t.Parallel()
	ctx := test.Logging(t)
	status := readTestdata(t, "testdata/chisel.status")
	// manifest.wall is this document compressed with zstd.
	wall := zstdCompress(t, readTestdata(t, "testdata/chisel.jsonwall"))
	installed := readTestdata(t, "testdata/chisel-installed.status")
	headers := readTestdata(t, "testdata/chisel-status-headers.status")

	tt := []struct {
		name        string
		files       map[string][]byte
		want        []*claircore.Package
		legacyEmpty bool
	}{
		{
			name: "Status",
			files: map[string][]byte{
				dpkgStatusPath: status,
			},
			want:        chiselStatusPackages(),
			legacyEmpty: true,
		},
		{
			name: "StatusWithInfo",
			files: map[string][]byte{
				dpkgStatusPath: installed,
				dpkgInfoDir:    nil,
			},
		},
		{
			name: "Manifest",
			files: map[string][]byte{
				chiselManifestPath: wall,
			},
			want: []*claircore.Package{
				manifestPkg("hello", "2.10-3build1", "amd64"),
			},
		},
		{
			name: "StatusPreferredOverManifest",
			files: map[string][]byte{
				dpkgStatusPath:     status,
				chiselManifestPath: wall,
			},
			want: chiselStatusPackages(),
		},
		{
			name: "StatusHeaderStillRequiredWhenPresent",
			files: map[string][]byte{
				dpkgStatusPath:     headers,
				chiselManifestPath: wall,
			},
			want: []*claircore.Package{
				{
					Name:      "installed",
					Version:   "2",
					Kind:      types.BinaryPackage,
					Arch:      "amd64",
					PackageDB: dpkgStatusPath,
					Source: &claircore.Package{
						Name:      "installed",
						Version:   "2",
						Kind:      types.SourcePackage,
						PackageDB: dpkgStatusPath,
					},
				},
				{
					Name:      "present",
					Version:   "1",
					Kind:      types.BinaryPackage,
					Arch:      "amd64",
					PackageDB: dpkgStatusPath,
					Source: &claircore.Package{
						Name:      "present",
						Version:   "1",
						Kind:      types.SourcePackage,
						PackageDB: dpkgStatusPath,
					},
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			layer := chiselLayer(t, ctx, tc.files)

			if tc.legacyEmpty {
				var legacy Scanner
				got, err := legacy.Scan(ctx, layer)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 0 {
					t.Fatalf("dpkg scanner reported %d packages", len(got))
				}
			}

			var s ChiselDetector
			got, err := s.Scan(ctx, layer)
			if err != nil {
				t.Fatal(err)
			}
			if !cmp.Equal(got, tc.want) {
				t.Fatal(cmp.Diff(tc.want, got))
			}
		})
	}
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func chiselStatusPackages() []*claircore.Package {
	src := func(name, version string) *claircore.Package {
		return &claircore.Package{
			Name:      name,
			Version:   version,
			Kind:      types.SourcePackage,
			PackageDB: dpkgStatusPath,
		}
	}
	bin := func(name, version, arch string, source *claircore.Package) *claircore.Package {
		return &claircore.Package{
			Name:      name,
			Version:   version,
			Kind:      types.BinaryPackage,
			Arch:      arch,
			PackageDB: dpkgStatusPath,
			Source:    source,
		}
	}
	gcc := src("gcc-14", "14-20240412-0ubuntu1")
	return []*claircore.Package{
		bin("base-files", "13ubuntu10.1", "amd64", src("base-files", "13ubuntu10.1")),
		bin("ca-certificates", "20240203", "all", src("ca-certificates", "20240203")),
		bin("gcc-14-base", "14-20240412-0ubuntu1", "amd64", gcc),
		bin("libc6", "2.39-0ubuntu8.3", "amd64", src("glibc", "2.39-0ubuntu8.3")),
		bin("libgcc-s1", "14-20240412-0ubuntu1", "amd64", gcc),
		bin("libssl3t64", "3.0.13-0ubuntu3.4", "amd64", src("openssl", "3.0.13-0ubuntu3.4")),
		bin("libstdc++6", "14-20240412-0ubuntu1", "amd64", gcc),
		bin("openssl", "3.0.13-0ubuntu3.4", "amd64", src("openssl", "3.0.13-0ubuntu3.4")),
		bin("zlib1g", "1:1.3.dfsg-3.1ubuntu2.1", "amd64", src("zlib", "1:1.3.dfsg-3.1ubuntu2.1")),
	}
}

func manifestPkg(name, version, arch string) *claircore.Package {
	return &claircore.Package{
		Name:      name,
		Version:   version,
		Kind:      types.BinaryPackage,
		Arch:      arch,
		PackageDB: chiselManifestPath,
		Source: &claircore.Package{
			Name:      name,
			Version:   version,
			Kind:      types.SourcePackage,
			PackageDB: chiselManifestPath,
		},
	}
}

// chiselLayer builds a layer. A nil file body is a directory.
func chiselLayer(t *testing.T, ctx context.Context, files map[string][]byte) *claircore.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		hdr := &tar.Header{Name: name}
		if body == nil {
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = 0o755
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			continue
		}
		hdr.Typeflag = tar.TypeReg
		hdr.Mode = 0o644
		hdr.Size = int64(len(body))
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var l claircore.Layer
	if err := l.Init(ctx, &test.AnyDescription, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	})
	return &l
}

func zstdCompress(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
