package ovalutil

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/quay/goval-parser/oval"

	"github.com/quay/claircore"
	"github.com/quay/claircore/internal/rpmver"
	"github.com/quay/claircore/toolkit/types"
)

type DefinitionType string

const (
	CVEDefinition        DefinitionType = "cve"
	RHBADefinition       DefinitionType = "rhba"
	RHEADefinition       DefinitionType = "rhea"
	RHSADefinition       DefinitionType = "rhsa"
	UnaffectedDefinition DefinitionType = "unaffected"
	NoneDefinition       DefinitionType = "none"
)

var moduleCommentRegex, definitionTypeRegex *regexp.Regexp

func init() {
	moduleCommentRegex = regexp.MustCompile(`(Module )(.*)( is enabled)`)
	definitionTypeRegex = regexp.MustCompile(`^oval\:com\.redhat\.([a-z]+)\:def\:\d+$`)
}

// ProtoVulnsFunc allows a caller to create prototype vulnerabilities that will be
// copied and further defined for every applicable oval.Criterion discovered.
//
// This allows the caller to use oval.Definition fields and closure syntax when
// defining how a vulnerability should be parsed
type ProtoVulnsFunc func(def oval.Definition) ([]*claircore.Vulnerability, error)

// RPMDefsToVulns iterates over the definitions in an oval root and assumes RPMInfo objects and states.
//
// Each criterion with an EVR string becomes a vulnerability. Sibling
// less-than checks on the same RPM object and architecture in an explicit
// AND group use the earliest bound.
func RPMDefsToVulns(ctx context.Context, root *oval.Root, protoVulns ProtoVulnsFunc) ([]*claircore.Vulnerability, error) {
	vulns := make([]*claircore.Vulnerability, 0, 10000)
	var cris []rpmCriterion
	bounds := make(map[rpmBoundKey]int) // Index of the first finding for each bound.
	for _, def := range root.Definitions.Definitions {
		// create our prototype vulnerability
		protoVulns, err := protoVulns(def)
		if err != nil {
			slog.DebugContext(ctx, "could not create prototype vulnerabilities",
				"reason", err,
				"def_id", def.ID)
			continue
		}
		if len(protoVulns) == 0 {
			continue
		}
		// recursively collect criterions for this definition
		cris = cris[:0]
		walkCriteria(&def.Criteria, func(group *oval.Criteria, criterion *oval.Criterion) {
			cris = append(cris, rpmCriterion{Criterion: criterion, group: group})
		})
		enabledModules := getEnabledModules(cris)
		if len(enabledModules) == 0 {
			// add default empty module
			enabledModules = append(enabledModules, "")
		}
		clear(bounds)
		findingsPerCriterion := len(enabledModules) * len(protoVulns)
		// unpack criterions into vulnerabilities
		for _, criterion := range cris {
			// if test object is not rmpinfo_test the provided test is not
			// associated with a package. this criterion will be skipped.
			test, err := TestLookup(root, criterion.TestRef, func(kind string) bool {
				if kind != "rpminfo_test" {
					return false
				}
				return true
			})
			switch {
			case errors.Is(err, nil):
			case errors.Is(err, errTestSkip):
				continue
			default:
				slog.DebugContext(ctx, "test ref lookup failure, moving to next criterion", "test_ref", criterion.TestRef)
				continue
			}

			objRefs := test.ObjectRef()
			stateRefs := test.StateRef()

			// from the rpminfo_test specification found here: https://oval.mitre.org/language/version5.7/ovaldefinition/documentation/linux-definitions-schema.html
			// "The required object element references a rpminfo_object and the optional state element specifies the data to check.
			//  The evaluation of the test is guided by the check attribute that is inherited from the TestType."
			//
			// thus we *should* only need to care about a single rpminfo_object and optionally a state object providing the package's fixed-in version.

			if len(objRefs) == 0 {
				slog.DebugContext(ctx, "test has no object reference, moving to next criterion", "test_ref", criterion.TestRef)
				continue
			}

			objRef := objRefs[0].ObjectRef
			object, err := rpmObjectLookup(root, objRef)
			switch {
			case errors.Is(err, nil):
			case errors.Is(err, errObjectSkip):
				// We only handle rpminfo_objects.
				continue
			default:
				slog.DebugContext(ctx, "failed object lookup, moving to next criterion",
					"reason", err,
					"object_ref", objRef)
				continue
			}

			// state refs are optional, so this is not a requirement.
			// if a state object is discovered, we can use it to find
			// the "fixed-in-version"
			var state *oval.RPMInfoState
			if len(stateRefs) > 0 {
				stateRef := stateRefs[0].StateRef
				state, err = rpmStateLookup(root, stateRef)
				if err != nil {
					slog.DebugContext(ctx, "failed state lookup, moving to next criterion",
						"reason", err,
						"state_ref", stateRef)
					continue
				}
				// if we find a state, but this state does not contain an EVR,
				// we are not looking at a linux package.
				if state.EVR == nil {
					continue
				}
			}

			if criterion.group.Operator == "AND" && len(criterion.group.Criterions) > 1 && !criterion.Negate &&
				len(objRefs) == 1 && len(stateRefs) == 1 && test.(*oval.RPMInfoTest).Check == "at least one" &&
				state.EVR.Operation == oval.OpLessThan && state.Epoch == nil && state.Release == nil &&
				state.RPMVersion == nil && state.SignatureKeyID == nil {
				key := rpmBoundKey{group: criterion.group, object: objRef}
				if arch := state.Arch; arch != nil {
					key.archOp, key.arch = arch.Operation, arch.Body
					// Only reorder alternatives that contain no regex metacharacters.
					if arch.Operation == oval.OpPatternMatch && literalArchAlternatives.MatchString(arch.Body) {
						alternatives := strings.Split(arch.Body, "|")
						slices.Sort(alternatives)
						key.arch = strings.Join(slices.Compact(alternatives), "|")
					}
				}
				if i, ok := bounds[key]; !ok {
					bounds[key] = len(vulns)
				} else {
					previous, previousErr := rpmver.Parse(vulns[i].FixedInVersion)
					current, currentErr := rpmver.Parse(state.EVR.Body)
					if previousErr == nil && currentErr == nil {
						if rpmver.Compare(&current, &previous) < 0 {
							for _, vuln := range vulns[i : i+findingsPerCriterion] {
								vuln.FixedInVersion = state.EVR.Body
							}
						}
						continue
					}
				}
			}

			for _, module := range enabledModules {
				for _, protoVuln := range protoVulns {
					vuln := *protoVuln
					vuln.Package = &claircore.Package{
						Name:   object.Name,
						Module: module,
						Kind:   types.BinaryPackage,
					}
					if state != nil {
						vuln.FixedInVersion = state.EVR.Body
						if state.Arch != nil {
							vuln.ArchOperation = mapArchOp(state.Arch.Operation)
							vuln.Package.Arch = state.Arch.Body
						}
					}
					vulns = append(vulns, &vuln)
				}
			}
		}
	}

	return vulns, nil
}

func mapArchOp(op oval.Operation) claircore.ArchOp {
	switch op {
	case oval.OpEquals:
		return claircore.OpEquals
	case oval.OpNotEquals:
		return claircore.OpNotEquals
	case oval.OpPatternMatch:
		return claircore.OpPatternMatch
	default:
	}
	return claircore.ArchOp(0)
}

type rpmCriterion struct {
	*oval.Criterion
	group *oval.Criteria
}

type rpmBoundKey struct {
	group        *oval.Criteria
	object, arch string
	archOp       oval.Operation
}

var literalArchAlternatives = regexp.MustCompile(`^[A-Za-z0-9_-]+(\|[A-Za-z0-9_-]+)+$`)

func walkCriteria(node *oval.Criteria, visit func(*oval.Criteria, *oval.Criterion)) {
	for i := range node.Criterias {
		walkCriteria(&node.Criterias[i], visit)
	}
	for i := range node.Criterions {
		visit(node, &node.Criterions[i])
	}
}

func getEnabledModules(cris []rpmCriterion) []string {
	enabledModules := []string{}
	for _, criterion := range cris {
		matches := moduleCommentRegex.FindStringSubmatch(criterion.Comment)
		if matches != nil && len(matches) > 2 && matches[2] != "" {
			moduleNameStream := matches[2]
			enabledModules = append(enabledModules, moduleNameStream)
		}
	}
	return enabledModules
}

func rpmObjectLookup(root *oval.Root, ref string) (*oval.RPMInfoObject, error) {
	kind, index, err := root.Objects.Lookup(ref)
	if err != nil {
		return nil, err
	}
	if kind != "rpminfo_object" {
		return nil, fmt.Errorf("oval: got kind %q: %w", kind, errObjectSkip)
	}
	return &root.Objects.RPMInfoObjects[index], nil
}

func rpmStateLookup(root *oval.Root, ref string) (*oval.RPMInfoState, error) {
	kind, index, err := root.States.Lookup(ref)
	if err != nil {
		return nil, err
	}
	if kind != "rpminfo_state" {
		return nil, fmt.Errorf("bad kind: %s", kind)
	}
	return &root.States.RPMInfoStates[index], nil
}

// GetDefinitionType parses an OVAL definition and extracts its type from ID.
func GetDefinitionType(def oval.Definition) (DefinitionType, error) {
	match := definitionTypeRegex.FindStringSubmatch(def.ID)
	if len(match) != 2 { // we should have match of the whole string and one submatch
		return "", errors.New("cannot parse definition ID for its type")
	}
	return DefinitionType(match[1]), nil
}
