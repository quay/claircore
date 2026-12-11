// Package jar implements a scanner on Java archive (jar) files.
//
// In addition to bog standard archives, this package attempts to handle more
// esoteric uses, also.
//
// Throughout the code and comments, "jar" should be understood to mean "any
// kind of JVM archive." A brief primer on the different kinds:
//
//   - jar:
//     Java Archive. It's a zip with a manifest file, some compiled class files,
//     and other assets.
//
//   - fatjar/onejar:
//     Some jars unpacked, merged, then repacked. I gather this isn't in favor in
//     the java scene.
//
//   - war:
//     Webapp Archive. These are consumed by application servers like Tomcat, and
//     are an all-in-one of code, dependencies, and metadata for configuring the
//     server.
//
//   - ear:
//     Enterprise Archive. These are bundles of wars, with hook points for
//     configuration. They're only used on JEE servers, so they're comparatively
//     rare in the real world.
package jar

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/textproto"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/quay/claircore/java/bom"
	"github.com/quay/claircore/toolkit/log"
	"github.com/quay/claircore/toolkit/types/cpe"
)

// MinSize is the absolute minimum size for a jar.
//
// This is the size of an empty zip. Files smaller than this cannot be jars.
const MinSize = 22

// Parse returns Info structs describing all of the discovered "artifacts" in
// the jar.
//
// An embedded SBoM is the preferred source of information. When one is
// found, it is assumed correct for the archive and bundled jars are not
// examined. Otherwise, POM properties are used, falling back to the jar
// manifest and then the archive name, and bundled jars are examined.
//
// The provided name is expected to be the full path within the layer to the jar
// file being provided as "z".
func Parse(ctx context.Context, name string, z *zip.Reader) ([]Info, error) {
	ctx, span := tracer.Start(ctx, "Parse")
	defer span.End()
	return parse(log.With(ctx, "jar", name), srcPath{name}, z)
}

// SrcPath is a helper for tracking where an archive member is.
// The [Push] and [Pop] methods are not concurrency-safe.
type srcPath []string

func (p srcPath) String() string {
	return strings.Join(p, ":")
}

func (p srcPath) Cur() string {
	return p[len(p)-1]
}

func (p *srcPath) Push(n string) {
	*p = append(*p, n)
}

func (p *srcPath) Pop() string {
	r := (*p)[len(*p)-1]
	*p = (*p)[:len(*p)-1]
	return r
}

// Parse is the inner function that uses a srcPath to keep track of recursions.
func parse(ctx context.Context, name srcPath, z *zip.Reader) ([]Info, error) {
	ctx, span := tracer.Start(ctx, "parse")
	defer span.End()
	ctx = log.With(ctx, "name", name.String())

	// This uses an admittedly non-idiomatic, C-like goto construction. We want
	// to attempt a few heuristics and keep the results of the first one that
	// looks good. This does mean that there are restrictions on declarations in
	// the following block.

	var ret []Info
	var i Info
	var err error
	base := filepath.Base(name.Cur())
	// TODO(hank) It may be worth reworking this to process the jar manifest
	// first, to be able to make use of keys like "Sbom-Location" and
	// "Sbom-Format".

	// First, check an embedded SBoM.
	//
	// If found, assume it's correct for its entire tree of jars.
	ret, err = extractSBOM(ctx, name, z)
	switch {
	case errors.Is(err, nil):
		slog.DebugContext(ctx, "using discovered SBoM file(s); skipping examining jars")
		return ret, nil
	case errors.Is(err, errUnpopulated):
	default:
		return nil, archiveErr(name, err)
	}

	// Then, try the pom.properties files. Fatjars hopefully have the multiple
	// properties files preserved.
	ret, err = extractProperties(ctx, name, z)
	switch {
	case errors.Is(err, nil):
		slog.DebugContext(ctx, "using discovered properties file(s)")
		goto Finish
	case errors.Is(err, errUnpopulated):
	case strings.HasPrefix(base, "javax") && errors.Is(err, ErrNotAJar):
	default:
		return nil, archiveErr(name, err)
	}
	// Look at the jar manifest if that fails.
	i, err = extractManifest(ctx, name, z)
	switch {
	case errors.Is(err, nil):
		slog.DebugContext(ctx, "using discovered manifest")
		ret = append(ret, i)
		goto Finish
	case errors.Is(err, errUnpopulated) || errors.Is(err, errInsaneManifest):
	case strings.HasPrefix(base, "javax") && errors.Is(err, ErrNotAJar):
	default:
		return nil, archiveErr(name, err)
	}
	// Try to learn something from the name of the jar if that fails.
	i, err = checkName(ctx, name.Cur())
	switch {
	case errors.Is(err, nil):
		slog.DebugContext(ctx, "using name mangling")
		ret = append(ret, i)
		goto Finish
	case errors.Is(err, errUnpopulated):
	default:
		return nil, archiveErr(name, err)
	}

	// At this point, we have yet to find anything other than the file
	// extension which can help confirm this is, in fact, a JAR.
	// We accept this, and continue to search through the non-standard JAR
	// in case we may find any valid inner JARs.

Finish:
	// Now, we need to examine any jars bundled in this jar.
	inner, err := extractInner(ctx, name, z)
	if err != nil {
		return nil, archiveErr(name, err)
	}
	if ct := len(inner); ct != 0 {
		slog.DebugContext(ctx, "found embedded jars", "count", ct)
	}
	ret = append(ret, inner...)

	return ret, nil
}

// TODO(hank) All these functions that return a slice should return an iterator.

// ProductCPEs returns product CPEs from CycloneDX documents under META-INF/sbom/.
// A jar with no such document returns a nil slice.
func ProductCPEs(ctx context.Context, z *zip.Reader) ([]cpe.WFN, error) {
	ctx, span := tracer.Start(ctx, "ProductCPEs")
	defer span.End()
	infos, err := extractSBOM(ctx, srcPath{"."}, z)
	switch {
	case errors.Is(err, nil):
	case errors.Is(err, errUnpopulated):
		return nil, nil
	default:
		return nil, err
	}
	var out []cpe.WFN
	seen := make(map[string]struct{})
	for _, info := range infos {
		for _, w := range info.CPEs {
			s := w.String()
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, w)
		}
	}
	return out, nil
}

// ExtractSBOM looks for CycloneDX JSON and XML files underneath "META-INF/sbom/" and
// attempts to read them using the Red Hat-flavored rules in the "bom" package.
//
// This function should transparently handle the file being gzipped in addition
// to the zip compression.
func extractSBOM(ctx context.Context, name srcPath, z *zip.Reader) ([]Info, error) {
	ctx, span := tracer.Start(ctx, "extractSBOM")
	defer span.End()
	// Avoid using the fs interface for the odd (but observed) case where
	// intermediate directories are not present.
	dup := make(map[string]struct{})
	files := func(yield func(*zip.File, bool) bool) {
		for _, f := range z.File {
			// Can only report a bad pattern, and these are static.
			okJSON, _ := path.Match(`META-INF/sbom/*.cdx.json*`, f.Name)
			okXML, _ := path.Match(`META-INF/sbom/*.cdx.xml*`, f.Name)
			if !okJSON && !okXML {
				continue
			}
			norm, after, isGz := strings.Cut(f.Name, ".gz")
			if after != "" { // Unknown name.
				continue
			}
			if _, ok := dup[norm]; ok {
				continue
			}
			dup[norm] = struct{}{}
			if !yield(f, isGz) {
				return
			}
		}
	}
	var out []Info
	var zr *gzip.Reader
	for f, isGz := range files {
		// The central-directory size is not trustworthy.
		if f.UncompressedSize64 > bom.MaxDocument {
			return nil, mkErr("opening SBoM", bom.ErrTooLarge)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, mkErr("opening SBoM", err)
		}
		var b []byte
		// Odd control flow to avoid extra open zip members.
		switch {
		case !isGz:
			b, err = bom.ReadMax(rc)
		case isGz && zr == nil:
			zr = new(gzip.Reader)
			fallthrough
		case isGz && zr != nil:
			err = zr.Reset(rc)
			if err != nil {
				break
			}
			b, err = bom.ReadMax(zr)
		default:
			panic("unreachable")
		}
		rc.Close()
		if err != nil {
			return nil, mkErr("opening SBoM", err)
		}

		format, err := bom.FormatFromName(f.Name)
		if err != nil {
			return nil, mkErr("loading SBoM", err)
		}
		pkgs, err := bom.LoadCDX(ctx, bytes.NewReader(b), format)
		switch {
		case err == nil:
		case errors.Is(err, bom.ErrNoProduct),
			errors.Is(err, bom.ErrNoComponents),
			errors.Is(err, bom.ErrNoDependencies),
			errors.Is(err, bom.ErrParse):
			continue
		default:
			return nil, mkErr("loading SBoM", err)
		}
		for pkg, err := range pkgs {
			if err != nil {
				return nil, mkErr("reading SBoM", err)
			}
			i := len(out)
			out = append(out, Info{})
			err = out[i].parseSBOM(ctx, pkg)
			if err != nil {
				return nil, mkErr("parsing SBoM package", err)
			}
			name.Push(f.Name)
			out[i].Kind = SourceSBOM
			out[i].Source = name.String()
			name.Pop()
		}
	}

	if len(out) == 0 {
		return nil, errUnpopulated
	}
	return out, nil
}

// ExtractManifest attempts to open the manifest file at the well-known path.
//
// Reports NotAJar if the file doesn't exist.
func extractManifest(ctx context.Context, name srcPath, z *zip.Reader) (Info, error) {
	ctx, span := tracer.Start(ctx, "extractManifest")
	defer span.End()
	const manifestPath = `META-INF/MANIFEST.MF`
	mf, err := z.Open(manifestPath)
	switch {
	case errors.Is(err, nil):
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, zip.ErrFormat):
		err = notAJar(name, err)
		fallthrough
	default:
		return Info{}, mkErr("opening manifest", err)
	}
	defer mf.Close()
	var i Info
	err = i.parseManifest(ctx, mf)
	if err != nil {
		return Info{}, mkErr("parsing manifest", err)
	}
	name.Push(manifestPath)
	i.Kind = SourceManifest
	i.Source = name.String()
	return i, nil
}

// ExtractProperties pulls pom.properties files out of the provided zip.
func extractProperties(ctx context.Context, name srcPath, z *zip.Reader) ([]Info, error) {
	ctx, span := tracer.Start(ctx, "extractProperties")
	defer span.End()
	const filename = "pom.properties"
	mf, err := z.Open(`META-INF`)
	switch {
	case errors.Is(err, nil):
	case errors.Is(err, fs.ErrNotExist),
		errors.Is(err, zip.ErrFormat),
		errors.Is(err, zip.ErrChecksum):
		return nil, mkErr("properties", notAJar(name, err))
	default:
		return nil, mkErr("properties", err)
	}
	mf.Close()
	var pf []string
	// Go through the zip looking for properties files.
	// We should end up with one info for every properties file.
	for _, f := range z.File {
		// Normalize the path to handle any attempted traversals
		// encoded in the file names.
		p := normName(f.Name)
		if path.Base(p) == filename {
			slog.DebugContext(ctx, "found properties file", "path", p)
			pf = append(pf, p)
		}
	}
	if len(pf) == 0 {
		slog.DebugContext(ctx, "properties not found")
		return nil, errUnpopulated
	}
	ret := make([]Info, len(pf))
	for i, p := range pf {
		f, err := z.Open(p)
		switch {
		case errors.Is(err, nil):
		case errors.Is(err, zip.ErrFormat), errors.Is(err, zip.ErrChecksum):
			return nil, mkErr("properties", notAJar(name, err))
		default:
			return nil, mkErr("failed opening properties", err)
		}
		err = ret[i].parseProperties(ctx, f)
		f.Close()
		if err != nil {
			return nil, mkErr("failed parsing properties", err)
		}
		name.Push(p)
		ret[i].Kind = SourceProperties
		ret[i].Source = name.String()
		name.Pop()
	}
	return ret, nil
}

// ExtractInner recurses into anything that looks like a jar in "z".
func extractInner(ctx context.Context, p srcPath, z *zip.Reader) ([]Info, error) {
	ctx, span := tracer.Start(ctx, "extractInner")
	defer span.End()
	ctx = log.With(ctx, "parent", p.String())
	var ret []Info
	// Zips need random access, so allocate a buffer for any we find.
	var buf bytes.Buffer
	h1, h256 := sha1.New(), sha256.New()
	hs := io.MultiWriter(h1, h256)
	checkFile := func(ctx context.Context, f *zip.File) error {
		name := normName(f.Name)
		// Check name.
		if !ValidExt(name) {
			return nil
		}
		fi := f.FileInfo()
		// Check size.
		if fi.Size() < MinSize {
			slog.DebugContext(ctx, "not actually a jar: too small", "member", name)
			return nil
		}
		rc, err := f.Open()
		if err != nil {
			return mkErr("failed opening file", err)
		}
		defer rc.Close()
		buf.Reset()
		buf.Grow(int(fi.Size()))
		h1.Reset()
		h256.Reset()
		sz, err := buf.ReadFrom(io.TeeReader(rc, hs))
		if err != nil {
			return mkErr("failed buffering file", err)
		}
		bs := buf.Bytes()
		// Let the zip reader determine if this is actually a valid zip file.
		// We cannot just check the header, as it's possible the jar file
		// starts off with a script. This scenario is explicitly mentioned in
		// the standard library: https://cs.opensource.google/go/go/+/refs/tags/go1.24.3:src/archive/zip/reader.go;l=41.
		zr, err := zip.NewReader(bytes.NewReader(bs), sz)
		switch {
		case errors.Is(err, nil):
		case errors.Is(err, io.EOF):
			// BUG(go1.21) Older versions of the stdlib can report io.EOF when
			// opening malformed zips.
			fallthrough
		case errors.Is(err, zip.ErrFormat):
			slog.DebugContext(ctx, "not actually a jar: invalid zip", "member", name)
			return nil
		default:
			return mkErr("failed opening inner zip", err)
		}

		p.Push(name)
		defer p.Pop()
		ps, err := parse(ctx, p, zr)
		switch {
		case errors.Is(err, nil):
		case errors.Is(err, ErrNotAJar) ||
			errors.Is(err, errInsaneManifest):
			slog.DebugContext(ctx, "not actually a jar", "reason", err, "member", name)
			return nil
		default:
			return mkErr("parse error", err)
		}
		ck1, ck256 := h1.Sum(make([]byte, 0, sha1.Size)), h256.Sum(make([]byte, 0, sha256.Size))
		for i := range ps {
			if len(ps[i].SHA1) == 0 {
				ps[i].SHA1 = ck1
			}
			if len(ps[i].SHA256) == 0 {
				ps[i].SHA256 = ck256
			}
		}
		ret = append(ret, ps...)
		return nil
	}

	for _, f := range z.File {
		if err := checkFile(ctx, f); err != nil {
			return nil, fmt.Errorf("walking %s: %s: %w", p, f.Name, err)
		}
	}

	if len(ret) == 0 {
		slog.DebugContext(ctx, "found no bundled jars")
	}
	return ret, nil
}

// NormName normalizes a name from a raw zip file header.
//
// This should be used in all cases that pull the name out of the zip header.
func normName(p string) string {
	return path.Join("/", p)[1:]
}

// NameRegexp is used to attempt to pull a name and version out of a jar's
// filename.
var nameRegexp = regexp.MustCompile(`([[:graph:]]+)-([[:digit:]][\-.[:alnum:]]*(?:-SNAPSHOT)?)\.jar`)

// CheckName tries to populate the Info just from the above regexp.
func checkName(ctx context.Context, name string) (Info, error) {
	m := nameRegexp.FindStringSubmatch(filepath.Base(name))
	if m == nil {
		slog.DebugContext(ctx, "name not useful")
		return Info{}, errUnpopulated
	}
	return Info{
		Name:    m[1],
		Version: m[2],
		Kind:    SourceName,
		Source:  ".",
	}, nil
}

// SourceKind records which producer filled an [Info].
type SourceKind uint8

const (
	SourceUnknown SourceKind = iota
	SourceSBOM
	SourceProperties
	SourceManifest
	SourceName
)

// Info reports the discovered information for a jar file.
//
// Any given jar may actually contain multiple jars or recombined classes.
type Info struct {
	// Name is the machine name found.
	//
	// Metadata that contains a "presentation" name isn't used to populate this
	// field.
	Name string
	// Version is the version.
	Version string
	// Source is the archive member used to populate the information. If the
	// name of the archive was used, this will be ".".
	// If this jar is embedded inside another jar or series of jars,
	// each jar file will be included and separated via ":".
	Source string
	// Kind is the producer that filled this Info.
	Kind SourceKind
	// CPEs are product names that provide this artifact.
	//
	// Currently only populated if the info source is an embedded SBoM.
	CPEs []cpe.WFN
	// SHA1 is populated with the SHA1 of the file if this entry was discovered
	// inside another archive.
	SHA1 []byte
	// SHA256 is populated with the SHA256 of the file if this entry was
	// discovered inside another archive.
	SHA256 []byte
	// Location is the component path from an embedded SBOM, when one is recorded.
	Location string
}

func (i *Info) String() string {
	var b strings.Builder
	b.WriteString(i.Name)
	b.WriteByte('/')
	b.WriteString(i.Version)
	if len(i.SHA1) != 0 {
		b.WriteString("(sha1:")
		hex.NewEncoder(&b).Write(i.SHA1)
		b.WriteByte(')')
	}
	if len(i.SHA256) != 0 {
		b.WriteString("(sha256:")
		hex.NewEncoder(&b).Write(i.SHA256)
		b.WriteByte(')')
	}
	b.WriteString(" [")
	b.WriteString(i.Source)
	b.WriteByte(']')
	return b.String()
}

// ErrUnpopulated is returned by the parse* methods when they didn't populate
// the Info struct.
var errUnpopulated = errors.New("unpopulated")

// ErrInsaneManifest is returned by the parse* method when it the expected sanity
// checks fail.
var errInsaneManifest = errors.New("jar manifest does not pass sanity checks")

// ParseSBOM does what it says on the tin.
//
// This attempts to make the [bom.Package] → [Info] → [claircore.Package]
// transformations equivalent to the [bom.Package] → [claircore.Package]
// transformation.
func (i *Info) parseSBOM(ctx context.Context, pkg bom.Package) error {
	ctx, span := tracer.Start(ctx, "Info.parseSBOM")
	defer span.End()
	for k, v := range pkg.Hashes {
		switch k {
		case bom.HashSHA1:
			i.SHA1 = v
		case bom.HashSHA256:
			i.SHA256 = v
		}
	}
	if pkg.PURL.Namespace == "" {
		i.Name = pkg.PURL.Name
	} else {
		i.Name = pkg.PURL.Namespace + ":" + pkg.PURL.Name
	}
	i.Version = pkg.PURL.Version
	i.CPEs = pkg.CPEs
	i.Location = pkg.Location
	return nil
}

// ParseManifest does what it says on the tin.
//
// This extracts "Main Attributes", as defined at
// https://docs.oracle.com/javase/8/docs/technotes/guides/jar/jar.html.
//
// This also examines "Bundle" metadata, aka OSGI metadata, as described in the
// spec: https://github.com/osgi/osgi/wiki/Release:-Bundle-Hook-Service-Specification-1.1
func (i *Info) parseManifest(ctx context.Context, r io.Reader) error {
	ctx, span := tracer.Start(ctx, "Info.parseManifest")
	defer span.End()
	tp := textproto.NewReader(bufio.NewReader(newMainSectionReader(r)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		slog.DebugContext(ctx, "unable to read manifest", "reason", err)
		return errInsaneManifest
	}
	// Sanity checks:
	switch {
	case len(hdr) == 0:
		slog.DebugContext(ctx, "no headers found")
		return errInsaneManifest
	case !manifestVer.MatchString(hdr.Get("Manifest-Version")):
		v := hdr.Get("Manifest-Version")
		slog.DebugContext(ctx, "invalid manifest version", "manifest_version", v)
		return errInsaneManifest
	case hdr.Get("Name") != "":
		slog.DebugContext(ctx, "martian manifest")
		// This shouldn't be happening in the Main section.
		return errInsaneManifest
	}

	var name, version string
	var groupID, artifactID string

	for _, key := range []string{
		"Group-Id",
		"Bundle-SymbolicName",
		"Implementation-Vendor-Id",
		"Implementation-Vendor",
		"Specification-Vendor",
	} {
		value := hdr.Get(key)
		if key == "Bundle-SymbolicName" {
			if i := strings.IndexByte(value, ';'); i != -1 {
				value = value[:i]
			}
		}
		if value != "" && !strings.Contains(value, " ") {
			groupID = value
			break
		}
	}

	for _, key := range []string{
		"Implementation-Title",
		"Specification-Title",
		"Bundle-Name",
		"Extension-Name",
		"Short-Name",
	} {
		value := hdr.Get(key)
		if value != "" && !strings.Contains(value, " ") {
			artifactID = value
			break
		}
	}

	if artifactID == groupID {
		artifactID = ""
	}

	// Trim to account for empty components.
	name = strings.Trim(groupID+":"+artifactID, ":")

	for _, key := range []string{
		"Bundle-Version",
		"Implementation-Version",
		"Plugin-Version",
		"Specification-Version",
	} {
		if v := hdr.Get(key); v != "" {
			version = v
			break
		}
	}

	if name == "" || version == "" {
		slog.DebugContext(ctx, "manifest not useful",
			slog.Group("attrs", "name", name, "version", version))
		return errUnpopulated
	}
	i.Name = name
	i.Version = version
	return nil
}

// NewMainSectionReader returns a reader wrapping "r" that reads until the main
// section of the manifest ends, or EOF. It appends newlines as needed to make
// the manifest parse like MIME headers.
//
// To quote from the spec:
//
//	A JAR file manifest consists of a main section followed by a list of
//	sections for individual JAR file entries, each separated by a newline. Both
//	the main section and individual sections follow the section syntax specified
//	above. They each have their own specific restrictions and rules.
//
//	The main section contains security and configuration information about the
//	JAR file itself, as well as the application or extension that this JAR file
//	is a part of. It also defines main attributes that apply to every individual
//	manifest entry.  No attribute in this section can have its name equal to
//	"Name". This section is terminated by an empty line.
//
//	The individual sections define various attributes for packages or files
//	contained in this JAR file. Not all files in the JAR file need to be listed
//	in the manifest as entries, but all files which are to be signed must be
//	listed. The manifest file itself must not be listed.  Each section must
//	start with an attribute with the name as "Name", and the value must be
//	relative path to the file, or an absolute URL referencing data outside the
//	archive.
//
// This is contradicted by the example given and manifests seen in the wild, so
// don't trust that the newline exists between sections.
func newMainSectionReader(r io.Reader) io.Reader {
	return &mainSectionReader{
		Reader: r,
	}
}

type mainSectionReader struct {
	io.Reader
	ended bool
}

var _ io.Reader = (*mainSectionReader)(nil)

// Read implements io.Reader.
func (m *mainSectionReader) Read(b []byte) (int, error) {
	switch {
	case len(b) == 0:
		return 0, nil
	case len(b) < 6: // Minimum size to detect the "Name" header.
		return 0, io.ErrShortBuffer
	case m.Reader == nil && m.ended:
		return 0, io.EOF
	case m.Reader == nil && !m.ended:
		b[0] = '\r'
		b[1] = '\n'
		b[2] = '\r'
		b[3] = '\n'
		m.ended = true
		return 4, io.EOF
	}

	n, err := m.Reader.Read(b)
	peek := b[:n]
	// Check for EOF conditions:
	hPos := bytes.Index(peek, nameHeader)
	switch {
	case hPos != -1:
		m.Reader = nil
		// Skip the newline that's at hPos
		b[hPos+1] = '\r'
		b[hPos+2] = '\n'
		n = hPos + 3
		m.ended = true
		return n, io.EOF
	case errors.Is(err, io.EOF) && n == 0:
		m.Reader = nil
	case errors.Is(err, io.EOF):
		m.Reader = nil
		m.ended = true
		slack := cap(b) - n
		switch {
		case bytes.HasSuffix(peek, []byte("\r\n\r\n")):
		case bytes.HasSuffix(peek, []byte("\r\n")) && slack >= 2:
			// add in extra line-end.
			b[n+0] = '\r'
			b[n+1] = '\n'
			n += 2
		case slack >= 4:
			b[n+0] = '\r'
			b[n+1] = '\n'
			b[n+2] = '\r'
			b[n+3] = '\n'
			n += 4
		default:
			m.ended = false
			// no slack space
			return n, nil
		}
	}
	return n, err
}

// NameHeader is the header that marks the end of the main section.
var nameHeader = []byte("\nName:")

// ManifestVer is a regexp describing a manifest version string.
//
// Our code doesn't need or prefer a certain manifest version, but every example
// seems to be "1.0"?
//
//	% find testdata/manifest -type f -exec awk '/Manifest-Version/{print}' '{}' +|sort|uniq
//	Manifest-Version: 1.0
var manifestVer = regexp.MustCompile(`[[:digit:]]+(\.[[:digit:]]+)*`)

// ParseProperties parses the pom properties file.
//
// This is the best-case scenario.
func (i *Info) parseProperties(ctx context.Context, r io.Reader) error {
	ctx, span := tracer.Start(ctx, "Info.parseProperties")
	defer span.End()
	var group, artifact, version string
	s := bufio.NewScanner(r)
	for s.Scan() && (group == "" || artifact == "" || version == "") {
		line := strings.TrimSpace(s.Text())
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch key {
		case "groupId":
			group = value
		case "artifactId":
			artifact = value
		case "version":
			version = value
		}
	}
	if err := s.Err(); err != nil {
		return mkErr("properties scanner", err)
	}
	if group == "" || artifact == "" || version == "" {
		slog.DebugContext(ctx, "properties not useful",
			slog.Group("attrs", "group", group, "artifact", artifact, "version", version))
		return errUnpopulated
	}

	i.Name = group + ":" + artifact
	i.Version = version
	return nil
}
