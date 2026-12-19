package alma

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/quay/goval-parser/oval"

	"github.com/quay/claircore"
	"github.com/quay/claircore/internal/xmlutil"
	"github.com/quay/claircore/pkg/ovalutil"
)

var advisoryID = regexp.MustCompile(`^ALSA-[0-9]{4}:A?[0-9]+$`)

func (u *updater) Parse(ctx context.Context, r io.ReadCloser) ([]*claircore.Vulnerability, error) {
	defer r.Close()
	var root oval.Root
	dec := xml.NewDecoder(r)
	dec.CharsetReader = xmlutil.CharsetReader
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("alma: decode OVAL: %w", err)
	}
	vulns, err := ovalutil.RPMDefsToVulns(ctx, &root, func(def oval.Definition) ([]*claircore.Vulnerability, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(def.ID, "oval:org.almalinux.alsa:def:") {
			return nil, nil
		}
		name := advisoryName(def)
		if name == "" {
			return nil, fmt.Errorf("alma: no valid ALSA ID in references or title for %s", def.ID)
		}
		return []*claircore.Vulnerability{{
			Updater:            u.Name(),
			Name:               name,
			Description:        def.Description,
			Issued:             def.Advisory.Issued.Date,
			Links:              ovalutil.Links(def),
			Severity:           def.Advisory.Severity,
			NormalizedSeverity: normalizeSeverity(def.Advisory.Severity),
			Dist:               u.dist,
		}}, nil
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(vulns) == 0 {
		return nil, errors.New("alma: no security advisory packages in OVAL feed")
	}
	return vulns, nil
}

func advisoryName(def oval.Definition) string {
	var fallback string
	for _, ref := range def.References {
		if advisoryID.MatchString(ref.RefID) {
			if ref.Source == "ALSA" {
				return ref.RefID
			}
			if fallback == "" {
				fallback = ref.RefID
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	for word := range strings.FieldsSeq(def.Title) {
		if id := strings.TrimSuffix(word, ":"); advisoryID.MatchString(id) {
			return id
		}
		break
	}
	return ""
}

func normalizeSeverity(severity string) claircore.Severity {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "low":
		return claircore.Low
	case "moderate":
		return claircore.Medium
	case "important":
		return claircore.High
	case "critical":
		return claircore.Critical
	default:
		return claircore.Unknown
	}
}
