package ovalutil

import (
	"encoding/xml"
	"fmt"
	"slices"
	"testing"

	"github.com/quay/goval-parser/oval"
)

func TestRPMConjunctiveBounds(t *testing.T) {
	const (
		later   = "0:1.0-1.el9_10"
		earlier = "0:1.0-1.el9_9"
		bounds  = `<criteria operator="AND"><criterion test_ref="later"/><criterion test_ref="earlier"/></criteria>`
		feed    = `<oval_definitions>
  <definitions><definition>%s</definition></definitions>
  <tests>
    <rpminfo_test id="later" check="at least one"><object object_ref="pkg"/><state state_ref="later"/></rpminfo_test>
    <rpminfo_test id="earlier" check="at least one"><object object_ref="pkg"/><state state_ref="earlier"/></rpminfo_test>
  </tests>
  <objects><rpminfo_object id="pkg"><name>example</name></rpminfo_object></objects>
  <states>
    <rpminfo_state id="later"><arch operation="pattern match">aarch64|x86_64</arch><evr operation="less than">%s</evr></rpminfo_state>
    <rpminfo_state id="earlier"><arch operation="pattern match">x86_64|aarch64</arch><evr operation="less than">%s</evr></rpminfo_state>
  </states>
</oval_definitions>`
	)
	for _, tt := range []struct {
		name, criteria string
		want           []string
	}{
		{"AND", bounds, []string{earlier}},
		{"separate branches", `<criteria operator="OR">` + bounds + `<criterion test_ref="later"/></criteria>`, []string{earlier, later}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var root oval.Root
			doc := fmt.Sprintf(feed, tt.criteria, later, earlier)
			if err := xml.Unmarshal([]byte(doc), &root); err != nil {
				t.Fatal(err)
			}
			vulns, err := RPMDefsToVulns(t.Context(), &root, protoVuln)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, v := range vulns {
				got = append(got, v.FixedInVersion)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("fixed versions = %v, want %v", got, tt.want)
			}
		})
	}
}

type definitionTypeTestCase struct {
	name string
	want DefinitionType
	def  oval.Definition
	err  bool
}

func TestGetDefinitionType(t *testing.T) {
	testCases := []definitionTypeTestCase{
		{
			def:  oval.Definition{ID: "oval:com.redhat.cve:def:20162166"},
			want: CVEDefinition,
			err:  false,
			name: "CVE",
		},
		{
			def:  oval.Definition{ID: "oval:com.redhat.unaffected:def:202014340"},
			want: UnaffectedDefinition,
			err:  false,
			name: "unaffected",
		},
		{
			def:  oval.Definition{ID: "oval:com.redhat.rhsa:def:20190966"},
			want: RHSADefinition,
			err:  false,
			name: "RHSA",
		},
		{
			def:  oval.Definition{ID: "oval:com.redhat.rhba:def:20193384"},
			want: RHBADefinition,
			err:  false,
			name: "RHBA",
		},
		{
			def:  oval.Definition{ID: "oval:com.redhat.rhea:def:20193845"},
			want: RHEADefinition,
			err:  false,
			name: "RHEA",
		},
		{
			def:  oval.Definition{ID: "oval:com.redhat.rhea::20193845"},
			want: "",
			err:  true,
			name: "malformed definition",
		},
		{
			def:  oval.Definition{ID: ""},
			want: "",
			err:  true,
			name: "empty ID",
		},
	}

	for _, tc := range testCases {
		got, err := GetDefinitionType(tc.def)
		if !tc.err && err != nil {
			t.Errorf("%q returned error while it shouldn't", tc.name)
		}
		if tc.err && err == nil {
			t.Errorf("%q didn't return error while it should", tc.name)
		}
		if tc.want != got {
			t.Errorf("%q failed: want %q, got %q", tc.name, tc.want, got)
		}
	}
}
