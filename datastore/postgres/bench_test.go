package postgres

import (
	"bytes"
	"crypto/md5"
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"

	"github.com/quay/claircore"
	"github.com/quay/claircore/internal/wart"
	"github.com/quay/claircore/test"
)

// This is a copy of the current implementation as of the addition of
// [BenchmarkMD5Vuln] to serve as a comparison.
func md5Baseline(v *claircore.Vulnerability) (string, []byte) {
	var b bytes.Buffer
	b.WriteString(v.Name)
	b.WriteString(v.Description)
	b.WriteString(v.Issued.String())
	b.WriteString(v.Links)
	b.WriteString(v.Severity)
	if v.Package != nil {
		b.WriteString(v.Package.Name)
		b.WriteString(v.Package.Version)
		b.WriteString(v.Package.Module)
		b.WriteString(v.Package.Arch)
		b.WriteString(wart.StringFromPackageKind(v.Package.Kind))
	}
	if v.Dist != nil {
		b.WriteString(v.Dist.DID)
		b.WriteString(v.Dist.Name)
		b.WriteString(v.Dist.Version)
		b.WriteString(v.Dist.VersionCodeName)
		b.WriteString(v.Dist.VersionID)
		b.WriteString(v.Dist.Arch)
		b.WriteString(v.Dist.CPE.BindFS()) // [BindFS] usage grandfathered in.
		b.WriteString(v.Dist.PrettyName)
	}
	if v.Repo != nil {
		b.WriteString(v.Repo.Name)
		b.WriteString(v.Repo.Key)
		b.WriteString(v.Repo.URI)
	}
	b.WriteString(v.ArchOperation.String())
	b.WriteString(v.FixedInVersion)
	if k, l, u := rangefmt(v.Range); k != nil {
		b.WriteString(*k)
		b.WriteString(l)
		b.WriteString(u)
	}
	b.WriteByte(0)
	b.WriteString(v.NormalizedSeverity.String())
	s := md5.Sum(b.Bytes())
	return "md5", s[:]
}

func TestNormalizedSeverityChangesVulnerabilityHash(t *testing.T) {
	v := claircore.Vulnerability{Severity: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"}
	seen := map[string]bool{}
	for _, severity := range []claircore.Severity{claircore.Unknown, claircore.Negligible, claircore.Low, claircore.Medium, claircore.High, claircore.Critical} {
		v.NormalizedSeverity = severity
		_, sum := md5Vuln(&v)
		if seen[string(sum)] {
			t.Fatalf("normalized severity %v reused a previous hash", severity)
		}
		seen[string(sum)] = true
	}
}

func TestHashEquivalent(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 1000,
		Values: func(vs []reflect.Value, _ *rand.Rand) {
			gen := test.GenUniqueVulnerabilities(1, "test")
			vs[0] = reflect.ValueOf(gen[0])
		},
	}
	if err := quick.CheckEqual(md5Baseline, md5Vuln, cfg); err != nil {
		t.Error(err)
	}
}

func BenchmarkMD5Vuln(b *testing.B) {
	vs := test.GenUniqueVulnerabilities(1, "test")
	run := func(f func(*claircore.Vulnerability) (string, []byte)) func(*testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				kind, hash := f(vs[0])
				if kind != hashMD5 || len(hash) != 16 {
					b.Fatal("???")
				}
			}
		}
	}
	b.Run("Baseline", run(md5Baseline))
	b.Run("Current", run(md5Vuln))
}

func BenchmarkVulnerabilityHash(b *testing.B) {
	vs := test.GenUniqueVulnerabilities(1, "test")
	b.Run("MD5", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			kind, hash := md5Vuln(vs[0])
			if kind != hashMD5 || len(hash) != 16 {
				b.Fatal("???")
			}
		}
	})
	b.Run("XXH64", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			kind, hash := xxhVuln(vs[0])
			if kind != hashXXH64 || len(hash) != 8 {
				b.Fatal("???")
			}
		}
	})
}
