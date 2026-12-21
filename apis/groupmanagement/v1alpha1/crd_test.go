package v1alpha1_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

// The CRDs of the group-management kinds as the apiserver admits them: the generated manifests pass the
// apiserver's own CRD validation (CEL compilation and the cost budget included), and their schemas and CEL
// rules accept and refuse what they say, run by the apiserver's own validators. No cluster is involved.

type crdFixture struct {
	crd  *apiextensions.CustomResourceDefinition
	s    *schema.Structural
	sv   apiservervalidation.SchemaValidator
	kind string
}

func load(t *testing.T, file, kind string) *crdFixture {
	t.Helper()
	b, err := os.ReadFile("../../../crds/" + file)
	if err != nil {
		t.Fatal(err)
	}
	v1 := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.Unmarshal(b, v1); err != nil {
		t.Fatal(err)
	}
	apiextensionsv1.SetObjectDefaults_CustomResourceDefinition(v1)
	in := &apiextensions.CustomResourceDefinition{}
	if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(v1, in, nil); err != nil {
		t.Fatal(err)
	}
	if len(in.Spec.Versions) != 1 || in.Spec.Validation == nil {
		t.Fatal("want one version with a schema")
	}
	s, err := schema.NewStructural(in.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	sv, _, err := apiservervalidation.NewSchemaValidator(in.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	return &crdFixture{crd: in, s: s, sv: sv, kind: kind}
}

func deepCopy(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func (f *crdFixture) wrap(spec map[string]any, name string) map[string]any {
	o := map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": f.kind,
		"metadata": map[string]any{"name": name, "namespace": "ns"}}
	if spec != nil {
		o["spec"] = deepCopy(spec)
	}
	defaulting.Default(o, f.s)
	return o
}

// admit runs what the apiserver runs on a write: defaulting, the schema, then the CEL rules (with the old object
// on an update). It returns the refusal, "" when admitted.
func (f *crdFixture) admit(spec, oldSpec map[string]any) string {
	return f.admitObj(f.wrap(spec, "x"), oldSpec, "x")
}

func (f *crdFixture) admitObj(o map[string]any, oldSpec map[string]any, oldName string) string {
	var errs field.ErrorList
	errs = append(errs, apiservervalidation.ValidateCustomResource(field.NewPath(""), o, f.sv)...)
	var old any
	if oldSpec != nil {
		old = f.wrap(oldSpec, oldName)
	}
	v := cel.NewValidator(f.s, true, celconfig.PerCallLimit)
	cerrs, _ := v.Validate(context.Background(), field.NewPath(""), f.s, o, old, celconfig.RuntimeCELCostBudget)
	errs = append(errs, cerrs...)
	if len(errs) == 0 {
		return ""
	}
	return errs.ToAggregate().Error()
}

func TestCRDsPassApiserverValidation(t *testing.T) {
	for _, f := range []string{"usergroups", "groupmappingrules", "groupscopes", "groupmemberships"} {
		fx := load(t, "identity.krateo.io_"+f+".yaml", "X")
		if errs := validation.ValidateCustomResourceDefinition(context.Background(), fx.crd); len(errs) > 0 {
			t.Fatalf("the apiserver would refuse %s:\n%v", f, errs.ToAggregate())
		}
	}
}

func ug(parent, name string) map[string]any {
	m := map[string]any{"name": name}
	if parent != "" {
		m["parent"] = parent
	}
	return m
}

func with(m map[string]any, kv ...any) map[string]any {
	m = deepCopy(m)
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func TestUserGroupSpec(t *testing.T) {
	fx := load(t, "identity.krateo.io_usergroups.yaml", "UserGroup")
	if got := fx.admit(ug("/tenants/a", "dev"), nil); got != "" {
		t.Fatalf("a valid group refused: %s", got)
	}
	if got := fx.admit(ug("", "ops"), nil); got != "" {
		t.Fatalf("a top-level group refused: %s", got)
	}
	// Defaults: parent "" and state Present.
	o := fx.wrap(ug("", "ops"), "x")
	sp := o["spec"].(map[string]any)
	if sp["parent"] != "" || sp["state"] != "Present" {
		t.Fatalf("defaults: %v", sp)
	}
	// Names of the installation may be anything but a path part: the policy, not the CRD, limits a person's.
	for _, ok := range []string{"child:abc", "Platform Admins", "a.b", strings.Repeat("a", 255)} {
		if got := fx.admit(ug("/x", ok), nil); got != "" {
			t.Errorf("name %q refused: %s", ok, got)
		}
	}
	for _, bad := range []string{"", "a/b", ".", "..", strings.Repeat("a", 256)} {
		if got := fx.admit(ug("/x", bad), nil); got == "" {
			t.Errorf("name %q admitted", bad)
		}
	}
	for _, bad := range []string{"tenants", "/tenants/", "/tenants//a", "/a/./b", "/a/../b", "/" + strings.Repeat("a", 1024)} {
		if got := fx.admit(ug(bad, "g"), nil); got == "" {
			t.Errorf("parent %q admitted", bad)
		}
	}
	if got := fx.admit(with(ug("/x", "g"), "description", strings.Repeat("d", 1025)), nil); got == "" {
		t.Error("an unbounded description admitted")
	}
	if got := fx.admit(with(ug("/x", "g"), "description", strings.Repeat("d", 1024)), nil); got != "" {
		t.Errorf("a 1024-character description refused: %s", got)
	}
	for _, bad := range []string{"present", "Deleted", ""} {
		if got := fx.admit(with(ug("/x", "g"), "state", bad), nil); got == "" {
			t.Errorf("state %q admitted", bad)
		}
	}
}

func TestUserGroupOnlyStateAndDescriptionChange(t *testing.T) {
	fx := load(t, "identity.krateo.io_usergroups.yaml", "UserGroup")
	base := ug("/tenants/a", "dev")
	for _, c := range []struct {
		what string
		next map[string]any
		want string // "" = admitted
	}{
		{"description", with(base, "description", "new"), ""},
		{"state Absent", with(base, "state", "Absent"), ""},
		{"parent", with(base, "parent", "/tenants/b"), "field_cannot_change:"},
		{"name", with(base, "name", "ops"), "field_cannot_change:"},
	} {
		got := fx.admit(c.next, base)
		if c.want == "" && got != "" {
			t.Errorf("%s refused: %s", c.what, got)
		}
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q in %q", c.what, c.want, got)
		}
	}
	// Absent, then back to Present: the cancel is a change of state like any other.
	abs := with(base, "state", "Absent")
	if got := fx.admit(with(base, "state", "Present"), abs); got != "" {
		t.Errorf("cancelling a removal refused: %s", got)
	}
	// The parent is create only also from the empty default.
	if got := fx.admit(ug("/x", "g"), ug("", "g")); !strings.Contains(got, "field_cannot_change:") {
		t.Errorf("a parent given to a top-level group: %q", got)
	}
}

func rule() map[string]any {
	return map[string]any{"group": "/tenants/a/dev", "identityProvider": "upstream", "attribute": "team", "value": "dev"}
}

func TestGroupMappingRuleSpec(t *testing.T) {
	fx := load(t, "identity.krateo.io_groupmappingrules.yaml", "GroupMappingRule")
	if got := fx.admit(rule(), nil); got != "" {
		t.Fatalf("a valid rule refused: %s", got)
	}
	sp := fx.wrap(rule(), "x")["spec"].(map[string]any)
	if sp["includeParents"] != false || sp["state"] != "Present" {
		t.Fatalf("defaults: %v", sp)
	}
	for k, bads := range map[string][]any{
		"group":            {"", "/", "tenants", "/a/", "/a//b", "/a/..", "/" + strings.Repeat("a", 1024)},
		"identityProvider": {"", "-x", "a/b", "a b", strings.Repeat("a", 256)},
		"attribute":        {"", strings.Repeat("a", 256)},
		"value":            {"", strings.Repeat("a", 513)},
		"state":            {"present", "Gone"},
		"includeParents":   {"yes"},
	} {
		for _, bad := range bads {
			if got := fx.admit(with(rule(), k, bad), nil); got == "" {
				t.Errorf("%s %v admitted", k, bad)
			}
		}
	}
	// Exact match: the value is a plain string with no pattern type, and the spec has nowhere to say "regex".
	if _, ok := fx.s.Properties["spec"].Properties["regex"]; ok {
		t.Error("a rule can state a pattern")
	}
}

func TestGroupMappingRuleOnlyStateChanges(t *testing.T) {
	fx := load(t, "identity.krateo.io_groupmappingrules.yaml", "GroupMappingRule")
	base := rule()
	for _, c := range []struct {
		field string
		v     any
	}{
		{"group", "/tenants/a/ops"}, {"identityProvider", "other"}, {"attribute", "unit"}, {"value", "ops"}, {"includeParents", true},
	} {
		if got := fx.admit(with(base, c.field, c.v), base); !strings.Contains(got, "field_cannot_change:") || !strings.Contains(got, "spec."+c.field) {
			t.Errorf("a changed %s: %q", c.field, got)
		}
	}
	if got := fx.admit(with(base, "state", "Absent"), base); got != "" {
		t.Errorf("requesting a removal refused: %s", got)
	}
	if got := fx.admit(base, with(base, "state", "Absent")); got != "" {
		t.Errorf("cancelling a removal refused: %s", got)
	}
}

func TestGroupMembershipState(t *testing.T) {
	fx := load(t, "identity.krateo.io_groupmemberships.yaml", "GroupMembership")
	base := map[string]any{"username": "ada", "group": "/tenants/a/dev", "identityProvider": map[string]any{"realm": "krateo"}}
	if got := fx.admit(base, nil); got != "" {
		t.Fatalf("a membership without state refused: %s", got)
	}
	if sp := fx.wrap(base, "x")["spec"].(map[string]any); sp["state"] != "Present" {
		t.Fatalf("default state: %v", sp["state"])
	}
	// An object stored before the field existed is read as Present and still updates.
	if got := fx.admit(with(base, "state", "Absent"), base); got != "" {
		t.Errorf("Absent refused: %s", got)
	}
	if got := fx.admit(with(base, "state", "Maybe"), nil); got == "" {
		t.Error("state Maybe admitted")
	}
	for _, c := range []struct {
		what string
		next map[string]any
	}{
		{"username", with(base, "username", "eve")},
		{"group", with(base, "group", "/tenants/a")},
		{"realm", with(base, "identityProvider", map[string]any{"realm": "other"})},
	} {
		if got := fx.admit(c.next, base); !strings.Contains(got, "field_cannot_change:") {
			t.Errorf("a changed %s: %q", c.what, got)
		}
	}
}

func TestGroupScopeIsNamedDefault(t *testing.T) {
	fx := load(t, "identity.krateo.io_groupscopes.yaml", "GroupScope")
	if got := fx.admitObj(fx.wrap(nil, "default"), nil, ""); got != "" {
		t.Errorf("default refused: %s", got)
	}
	if got := fx.admitObj(fx.wrap(nil, "other"), nil, ""); !strings.Contains(got, "named default") {
		t.Errorf("another name: %q", got)
	}
}

// The status is bounded: no list and no string is unbounded, so that a reconcile can never write an object the
// apiserver refuses for size, and the numbers of members are always numbers.
func TestStatusIsBounded(t *testing.T) {
	for _, f := range []struct{ file, kind string }{
		{"usergroups", "UserGroup"}, {"groupmappingrules", "GroupMappingRule"}, {"groupscopes", "GroupScope"},
	} {
		fx := load(t, "identity.krateo.io_"+f.file+".yaml", f.kind)
		var walk func(path string, s *schema.Structural)
		walk = func(path string, s *schema.Structural) {
			vv := s.ValueValidation
			if vv == nil {
				vv = &schema.ValueValidation{}
			}
			if s.Type == "string" && vv.MaxLength == nil && len(vv.Enum) == 0 && vv.Format != "date-time" {
				// conditions come from the provider-runtime and carry their own bounds
				if !strings.Contains(path, "conditions") && !strings.Contains(path, ".metadata") && path != ".apiVersion" && path != ".kind" {
					t.Errorf("%s %s: a string without maxLength", f.file, path)
				}
			}
			if s.Type == "array" && vv.MaxItems == nil && !strings.Contains(path, "conditions") {
				t.Errorf("%s %s: an array without maxItems", f.file, path)
			}
			for k, p := range s.Properties {
				p := p
				walk(path+"."+k, &p)
			}
			if s.Items != nil {
				walk(path+"[]", s.Items)
			}
		}
		walk("", fx.s)
	}
}

func TestMembersAreAlwaysNumbers(t *testing.T) {
	fx := load(t, "identity.krateo.io_usergroups.yaml", "UserGroup")
	m := fx.s.Properties["status"].Properties["members"]
	for _, k := range []string{"total", "addedHere", "throughRules", "other", "atLeast", "checkedAt"} {
		found := false
		for _, r := range m.ValueValidation.Required {
			found = found || r == k
		}
		if !found {
			t.Errorf("status.members.%s is not required", k)
		}
	}
	for _, k := range []string{"total", "addedHere", "throughRules", "other"} {
		if m.Properties[k].Type != "integer" {
			t.Errorf("status.members.%s is %q", k, m.Properties[k].Type)
		}
	}
}
