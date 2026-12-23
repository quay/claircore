package postgres

import (
	"crypto/md5"
	"hash"
	"io"
	"sync"
	"unsafe"

	"github.com/cespare/xxhash/v2"

	"github.com/quay/claircore"
	"github.com/quay/claircore/internal/wart"
)

func doHash[H hash.Hash](h H, v *claircore.Vulnerability) {
	tmp := make([]byte, 0, 64)
	writeString(h, v.Name)
	writeString(h, v.Description)
	// BUG(hank) This codified the naive string representation of a timestamp.
	// Changing this to use a "normal" [(time.Time).AppendText] call is a
	// breaking change.
	h.Write(v.Issued.AppendFormat(tmp, "2006-01-02 15:04:05.999999999 -0700 MST"))
	writeString(h, v.Links)
	writeString(h, v.Severity)
	if v.Package != nil {
		writeString(h, v.Package.Name)
		writeString(h, v.Package.Version)
		writeString(h, v.Package.Module)
		writeString(h, v.Package.Arch)
		writeString(h, wart.StringFromPackageKind(v.Package.Kind))
	}
	if v.Dist != nil {
		writeString(h, v.Dist.DID)
		writeString(h, v.Dist.Name)
		writeString(h, v.Dist.Version)
		writeString(h, v.Dist.VersionCodeName)
		writeString(h, v.Dist.VersionID)
		writeString(h, v.Dist.Arch)
		b, _ := v.Dist.CPE.AppendText(tmp)
		h.Write(b)
		writeString(h, v.Dist.PrettyName)
	}
	if v.Repo != nil {
		writeString(h, v.Repo.Name)
		writeString(h, v.Repo.Key)
		writeString(h, v.Repo.URI)
	}
	writeString(h, v.ArchOperation.String())
	writeString(h, v.FixedInVersion)
	if k, l, u := rangefmt(v.Range); k != nil {
		writeString(h, *k)
		writeString(h, l)
		writeString(h, u)
	}
	writeString(h, "\x00")
	writeString(h, v.NormalizedSeverity.String())
}

// WriteString is effectively [io.WriteString], except with an extra hack to
// avoid an allocation when the writer is not also an [io.StringWriter].
func writeString(w io.Writer, s string) (int, error) {
	if sw, ok := w.(io.StringWriter); ok {
		return sw.WriteString(s)
	}
	// SAFETY: Mutating the returned slice's data breaks Go's invariant that strings
	// are immutable. Don't do it!
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	return w.Write(b)
}

const (
	hashMD5   = `md5`
	hashXXH64 = `xxh64`
)

var (
	md5Pool sync.Pool
	xxhPool sync.Pool
)

func getMD5() hash.Hash {
	if v := md5Pool.Get(); v != nil {
		return v.(hash.Hash)
	}
	return md5.New()
}

func putMD5(h hash.Hash) {
	h.Reset()
	md5Pool.Put(h)
}

// Md5Vuln creates an md5 hash from the members of the passed-in Vulnerability,
// giving us a stable, context-free identifier for this revision of the
// Vulnerability.
func md5Vuln(v *claircore.Vulnerability) (string, []byte) {
	h := getMD5()
	defer putMD5(h)
	doHash(h, v)
	return hashMD5, h.Sum(nil)
}

func getXXH() *xxhash.Digest {
	if v := xxhPool.Get(); v != nil {
		return v.(*xxhash.Digest)
	}
	return xxhash.New()
}

func putXXH(d *xxhash.Digest) {
	d.Reset()
	xxhPool.Put(d)
}

func xxhVuln(v *claircore.Vulnerability) (string, []byte) {
	h := getXXH()
	defer putXXH(h)
	doHash(h, v)
	return hashXXH64, h.Sum(nil)
}
