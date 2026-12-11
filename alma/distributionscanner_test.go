package alma

import (
	"testing"
	"testing/fstest"

	"github.com/quay/claircore/toolkit/types/cpe"
)

func TestFindDistribution(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, path, release, version, cpe string
	}{
		{"8", "etc/os-release", "ID=\"almalinux\"\nVERSION_ID=\"8.10\"\nCPE_NAME=\"cpe:/o:almalinux:almalinux:8::baseos\"\n", "8.10", "cpe:/o:almalinux:almalinux:8::baseos"},
		{"9", "etc/os-release", "ID=\"almalinux\"\nVERSION_ID=\"9.9\"\nCPE_NAME=\"cpe:/o:almalinux:almalinux:9::baseos\"\n", "9.9", "cpe:/o:almalinux:almalinux:9::baseos"},
		{"10", "usr/lib/os-release", "ID=\"almalinux\"\nVERSION_ID=\"10.3\"\nCPE_NAME=\"cpe:/o:almalinux:almalinux:10.3\"\n", "10.3", "cpe:/o:almalinux:almalinux:10.3"},
		{"future minor", "etc/os-release", "ID=almalinux\nVERSION_ID=10.4\n", "10.4", ""},
		{"other distro", "etc/os-release", "ID=rocky\nID_LIKE=\"rhel almalinux\"\nVERSION_ID=10.3\n", "", ""},
		{"no release file", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := fstest.MapFS{}
			if tc.path != "" {
				sys[tc.path] = &fstest.MapFile{Data: []byte(tc.release)}
			}
			dist, err := findDistribution(t.Context(), sys)
			if err != nil {
				t.Fatal(err)
			}
			if tc.version == "" {
				if dist != nil {
					t.Fatalf("unexpected distribution: %+v", dist)
				}
				return
			}
			if dist == nil || dist.DID != "almalinux" || dist.VersionID != tc.version {
				t.Fatalf("got %+v, want almalinux %s", dist, tc.version)
			}
			if tc.cpe != "" && dist.CPE != cpe.MustUnbind(tc.cpe) {
				t.Errorf("CPE = %s, want %s", dist.CPE, tc.cpe)
			}
		})
	}
}

func TestReleaseFilePrecedenceAndErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, primary string
		wantDist      bool
	}{
		{"prefer etc", "ID=rocky\nVERSION_ID=8.6\n", false},
		{"malformed etc", "ID=almalinux\nmalformed line\n", false},
		{"missing version and invalid CPE", "ID=almalinux\nCPE_NAME=invalid\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := fstest.MapFS{
				"etc/os-release":     {Data: []byte(tc.primary)},
				"usr/lib/os-release": {Data: []byte("ID=almalinux\nVERSION_ID=8.6\n")},
			}
			dist, err := findDistribution(t.Context(), sys)
			if err != nil || (dist != nil) != tc.wantDist {
				t.Fatalf("got %+v, %v; want detected = %v", dist, err, tc.wantDist)
			}
			if dist != nil && (dist.DID != "almalinux" || dist.VersionID != "" || dist.CPE != (cpe.WFN{})) {
				t.Fatalf("expected distro identity without release and CPE, got %+v", dist)
			}
		})
	}
}
