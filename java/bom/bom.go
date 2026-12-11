// Package bom implements consuming Red Hat's java-flavored BOMs.
package bom

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"path"
	"slices"
	"strings"
	"unique"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/package-url/packageurl-go"

	"github.com/quay/claircore/internal/zreader"
	"github.com/quay/claircore/toolkit/types/cpe"
)

var (
	// ErrBadFormat is a sentinel error for Red Hat-flavor requirement checks.
	ErrBadFormat = errors.New("java/bom: bad format")

	// ErrTooLarge is returned when a document exceeds [MaxDocument].
	ErrTooLarge = errors.New("java/bom: document exceeds size limit")

	// ErrNoProduct is returned when a document has no product CPE on an excluded
	// framework component or on the root component. Callers should ignore the
	// document and continue scanning.
	ErrNoProduct = errors.New("java/bom: no product CPE")

	// ErrNoComponents is returned when a document has no component inventory.
	// Callers should ignore the document and continue scanning.
	ErrNoComponents = errors.New("java/bom: no components")

	// ErrNoDependencies is returned when a document has no dependency graph.
	// Callers should ignore the document and continue scanning. Components in
	// that document are not indexed.
	ErrNoDependencies = errors.New("java/bom: no dependencies")

	// ErrParse is returned when a document cannot be decoded.
	// Callers should ignore the document and continue scanning.
	ErrParse = errors.New("java/bom: cannot parse document")
)

// FormatFromName reports the encoding named by a CycloneDX filename.
// A trailing ".gz" is ignored.
func FormatFromName(name string) (cyclonedx.BOMFileFormat, error) {
	n := path.Base(name)
	n = strings.TrimSuffix(n, ".gz")
	switch {
	case strings.HasSuffix(n, ".cdx.json"):
		return cyclonedx.BOMFileFormatJSON, nil
	case strings.HasSuffix(n, ".cdx.xml"):
		return cyclonedx.BOMFileFormatXML, nil
	default:
		return 0, fmt.Errorf("java/bom: %q is not a CycloneDX filename", name)
	}
}

func formatError(msg string) error {
	return fmt.Errorf("%w: %s", ErrBadFormat, msg)
}

// MaxDocument is the most a compressed CycloneDX document may expand to.
// Jar members use the same limit.
const MaxDocument = 64 << 20

// ReadMax reads r until EOF or one byte past [MaxDocument].
// More than [MaxDocument] bytes returns [ErrTooLarge].
func ReadMax(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(r, MaxDocument+1)); err != nil {
		return nil, err
	}
	if buf.Len() > MaxDocument {
		return nil, ErrTooLarge
	}
	return buf.Bytes(), nil
}

// LoadCDX loads a Red Hat-Java-flavored CycloneDX SBoM in the encoding named by format.
// A compressed document is decompressed before parsing, and that expansion is limited to [MaxDocument].
func LoadCDX(ctx context.Context, r io.ReaderAt, format cyclonedx.BOMFileFormat) (iter.Seq2[Package, error], error) {
	in, kind, err := zreader.Detect(io.NewSectionReader(r, 0, -1))
	if err != nil {
		return nil, fmt.Errorf("java/bom: loading CycloneDX: %w", err)
	}
	defer in.Close()
	rd := io.Reader(in)
	if kind != zreader.KindNone {
		b, err := ReadMax(in)
		if err != nil {
			return nil, fmt.Errorf("java/bom: loading CycloneDX: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	var doc cyclonedx.BOM
	dec := cyclonedx.NewBOMDecoder(rd, format)
	// It is possible that in the wild we will see CycloneDX documents that we
	// cannot parse and find components in, this should not be an error.
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrParse, err)
	}
	if doc.Components == nil || len(*doc.Components) == 0 {
		return nil, ErrNoComponents
	}
	if doc.Metadata == nil || doc.Metadata.Component == nil {
		return nil, formatError("no root component")
	}
	root := doc.Metadata.Component
	if doc.Dependencies == nil || len(*doc.Dependencies) == 0 {
		return nil, ErrNoDependencies
	}
	cmps := *doc.Components
	deps := *doc.Dependencies
	depidx := slices.IndexFunc(deps, func(d cyclonedx.Dependency) bool {
		return d.Ref == root.BOMRef
	})
	if depidx == -1 {
		return nil, fmt.Errorf("java/bom: missing dependencies of root component %q", root.BOMRef)
	}

	// A package starts with the root CPE. An excluded framework's provides
	// entry replaces that list with the framework CPE. A package named by
	// more than one framework keeps each framework CPE.
	//
	// The result is a flat list of packages. A nested component becomes its
	// own package. The parent link is used once, to copy that parent's CPEs
	// onto the child, and is not stored. Children are not moved onto another
	// copy of the parent. A bom-ref is one package. When a top-level copy
	// exists, that copy is recorded, so its path and hash are kept.
	frameworks := make(map[string][]cpe.WFN)
	for i := range cmps {
		cm := &cmps[i]
		if !excludedFramework(cm) {
			continue
		}
		wfns, err := productWFNs(cm)
		if err != nil {
			return nil, fmt.Errorf("java/bom: framework %q: %w", cm.BOMRef, err)
		}
		if len(wfns) == 0 {
			continue
		}
		frameworks[cm.BOMRef] = wfns
	}
	var rootWFNs []cpe.WFN
	if root.CPE != "" {
		wfn, err := cpe.Unbind(root.CPE)
		if err != nil {
			return nil, fmt.Errorf("java/bom: root component %q: %w", root.BOMRef, err)
		}
		rootWFNs = []cpe.WFN{wfn}
	}
	attr := map[string][]cpe.WFN{}
	for i := range deps {
		d := &deps[i]
		wfns, ok := frameworks[d.Ref]
		if !ok || d.Provides == nil {
			continue
		}
		for _, ref := range *d.Provides {
			attr[ref] = appendWFNs(attr[ref], wfns)
		}
	}
	if len(frameworks) == 0 && len(rootWFNs) == 0 {
		return nil, ErrNoProduct
	}
	cpesFor := func(ref string) []cpe.WFN {
		if wfns, ok := attr[ref]; ok {
			return wfns
		}
		return rootWFNs
	}

	seq := func(yield func(Package, error) bool) {
		var skip skipPurls
		defer func() {
			if skip.count == 0 {
				return
			}
			slog.DebugContext(ctx, "skipped some purls", "skipped", &skip)
		}()
		// Top-level components are stored first. A nested copy of the same
		// bom-ref is stored only when no top-level copy exists.
		c := make(map[string]*cyclonedx.Component, len(cmps))
		for i := range cmps {
			cm := &cmps[i]
			if cm.BOMRef == "" {
				continue
			}
			if _, ok := c[cm.BOMRef]; !ok {
				c[cm.BOMRef] = cm
			}
		}
		var add func(*cyclonedx.Component)
		add = func(cm *cyclonedx.Component) {
			if cm == nil {
				return
			}
			if cm.BOMRef != "" {
				if _, ok := c[cm.BOMRef]; !ok {
					c[cm.BOMRef] = cm
				}
			}
			if cm.Components == nil {
				return
			}
			for i := range *cm.Components {
				add(&(*cm.Components)[i])
			}
		}
		for i := range cmps {
			add(&cmps[i])
		}
		cpesOf := map[string][]cpe.WFN{}
		record := func(cm *cyclonedx.Component, cpes []cpe.WFN) bool {
			if cm == nil {
				return yield(Package{}, errors.New("java/bom: missing component"))
			}
			if cm.BOMRef != "" {
				if _, ok := cpesOf[cm.BOMRef]; ok {
					return true
				}
				cpesOf[cm.BOMRef] = cpes
			}
			if !acceptedPURL(cm.PackageURL) {
				skip.Add(cm.PackageURL)
				return true
			}
			purl, err := packageurl.FromString(cm.PackageURL)
			if err != nil {
				return yield(Package{}, fmt.Errorf("java/bom: component %q: %w", cm.BOMRef, err))
			}
			var hashes map[unique.Handle[string]][]byte
			if cm.Hashes != nil {
				hs := *cm.Hashes
				hashes = make(map[unique.Handle[string]][]byte, len(hs))
				for _, h := range hs {
					k, known := hashnames[h.Algorithm]
					if !known {
						continue
					}
					// Assume everything is encoded as hex:
					v, err := hex.DecodeString(h.Value)
					if err != nil {
						return yield(Package{}, fmt.Errorf("java/bom: component %q: %w", cm.BOMRef, err))
					}
					hashes[k] = v
				}
			}
			var loc string
			if ev := cm.Evidence; ev != nil {
				if ocs := ev.Occurrences; ocs != nil {
					for _, oc := range *ocs {
						if oc.Location != "" {
							loc = oc.Location
							break
						}
					}
				}
			}
			ok := yield(Package{
				CPEs:     cpes,
				PURL:     purl,
				Hashes:   hashes,
				Location: loc,
			}, nil)
			if !ok {
				return false
			}
			if err := ctx.Err(); err != nil {
				yield(Package{}, context.Cause(ctx))
				return false
			}
			return true
		}
		// Record top-level components first and remember the CPEs for each
		// bom-ref. A component that is also nested keeps the top-level
		// copy's path, hash, and CPEs. This pass does not read children.
		for i := range cmps {
			cm := &cmps[i]
			if cm.BOMRef == root.BOMRef || excludedFramework(cm) {
				continue
			}
			if !record(cm, cpesFor(cm.BOMRef)) {
				return
			}
		}
		// The same bom-ref can appear twice. The top-level copy is the package
		// that is kept. Visit every copy anyway and emit each child as its
		// own package, using the CPEs already saved for the enclosing bom-ref.
		// A component with no bom-ref keeps no entry. Its children use the
		// CPEs saved for the enclosing component that has one.
		var nested func(*cyclonedx.Component, []cpe.WFN, bool) bool
		nested = func(cm *cyclonedx.Component, cpes []cpe.WFN, recorded bool) bool {
			if cm == nil || cm.Components == nil {
				return true
			}
			if cm.BOMRef != "" {
				if saved, ok := cpesOf[cm.BOMRef]; ok {
					cpes, recorded = saved, true
				}
			}
			for i := range *cm.Components {
				ch := &(*cm.Components)[i]
				if recorded && !record(ch, cpes) {
					return false
				}
				if !nested(ch, cpes, recorded) {
					return false
				}
			}
			return true
		}
		for i := range cmps {
			cm := &cmps[i]
			cpes, recorded := cpesOf[cm.BOMRef]
			// A top-level component with no bom-ref keeps no cpesOf entry.
			// Its children use the CPEs passed to record.
			if !recorded && cm.BOMRef == "" && cm.BOMRef != root.BOMRef && !excludedFramework(cm) {
				cpes, recorded = cpesFor(cm.BOMRef), true
			}
			if !nested(cm, cpes, recorded) {
				return
			}
		}
	}

	return seq, nil
}

func excludedFramework(cm *cyclonedx.Component) bool {
	return cm.Type == cyclonedx.ComponentTypeFramework && cm.Scope == cyclonedx.ScopeExcluded
}

// acceptedPURL reports whether a CycloneDX purl is recorded as a package.
func acceptedPURL(purl string) bool {
	return strings.HasPrefix(purl, "pkg:maven/") || strings.HasPrefix(purl, "pkg:npm/")
}

// productWFNs returns the product CPEs on a framework component.
// component.cpe is first. Additional CPEs come from evidence.identity.
func productWFNs(cm *cyclonedx.Component) ([]cpe.WFN, error) {
	var out []cpe.WFN
	add := func(s string) error {
		if s == "" {
			return nil
		}
		w, err := cpe.Unbind(s)
		if err != nil {
			return err
		}
		out = appendWFNs(out, []cpe.WFN{w})
		return nil
	}
	if err := add(cm.CPE); err != nil {
		return nil, err
	}
	if cm.Evidence == nil || cm.Evidence.Identity == nil {
		return out, nil
	}
	id := cm.Evidence.Identity
	var ids []cyclonedx.EvidenceIdentity
	if id.Identities != nil {
		ids = append(ids, (*id.Identities)...)
	}
	if id.Identity != nil {
		ids = append(ids, *id.Identity)
	}
	for _, ident := range ids {
		if ident.Field != cyclonedx.EvidenceIdentityFieldTypeCPE {
			continue
		}
		if err := add(ident.ConcludedValue); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendWFNs(dst, src []cpe.WFN) []cpe.WFN {
	seen := make(map[string]struct{}, len(dst)+len(src))
	for _, w := range dst {
		seen[w.String()] = struct{}{}
	}
	for _, w := range src {
		s := w.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		dst = append(dst, w)
	}
	return dst
}

var _ slog.LogValuer = (*skipPurls)(nil)

type skipPurls struct {
	examples []string
	count    int
}

func (s *skipPurls) Add(p string) {
	if len(s.examples) < 16 {
		s.examples = append(s.examples, p)
	}
	s.count++
}

// LogValue implements [slog.LogValuer].
func (s *skipPurls) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("count", s.count),
		slog.Any("examples", s.examples),
	)
}
