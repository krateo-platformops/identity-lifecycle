package v1alpha1_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

// The AccountInvitation CRD as the apiserver admits it: the generated manifest passes the
// apiserver's own CRD validation (CEL compilation and cost budget included), and its schema and
// CEL rules accept and refuse what they say. No cluster is involved.

func loadCRD(t *testing.T) *apiextensions.CustomResourceDefinition {
	t.Helper()
	b, err := os.ReadFile("../../../crds/identity.krateo.io_accountinvitations.yaml")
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
	return in
}

func invitation(change func(meta, spec map[string]any)) map[string]any {
	meta := map[string]any{"name": "ada"}
	spec := map[string]any{"username": "ada", "email": "ada@example.com", "firstName": "Ada", "lastName": "Example",
		"groups": []any{"/team-a"}}
	if change != nil {
		change(meta, spec)
	}
	return map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccountInvitation", "metadata": meta, "spec": spec}
}

func TestCRDPassesApiserverValidation(t *testing.T) {
	if errs := validation.ValidateCustomResourceDefinition(context.Background(), loadCRD(t)); len(errs) > 0 {
		t.Fatalf("the apiserver would refuse the CRD:\n%v", errs.ToAggregate())
	}
}

func TestInvitationRules(t *testing.T) {
	crd := loadCRD(t)
	s, err := schema.NewStructural(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	sv, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	celv := cel.NewValidator(s, true, celconfig.PerCallLimit)
	run := func(n, o map[string]any) string {
		var old any
		if o != nil {
			old = o
		}
		errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), n, sv)
		celErrs, _ := celv.Validate(context.Background(), field.NewPath(""), s, n, old, celconfig.RuntimeCELCostBudget)
		if errs = append(errs, celErrs...); len(errs) == 0 {
			return ""
		}
		return errs.ToAggregate().Error()
	}
	set := func(k string, v any) func(_, spec map[string]any) {
		return func(_, spec map[string]any) { spec[k] = v }
	}
	many := func(n int) []any {
		g := make([]any, n)
		for i := range g {
			g[i] = fmt.Sprintf("/team-%d", i)
		}
		return g
	}

	for _, c := range []struct {
		name     string
		new, old map[string]any
		want     string // substring of the refusal; empty: accepted
	}{
		{"a complete invitation", invitation(nil), nil, ""},
		{"no groups", invitation(func(_, s map[string]any) { delete(s, "groups") }), nil, ""},
		{"a nested group and twenty groups", invitation(set("groups", append(many(19), "/a/b c/d"))), nil, ""},
		{"the longest username", invitation(func(m, s map[string]any) {
			m["name"], s["username"] = strings.Repeat("a", 56), strings.Repeat("a", 56)
		}), nil, ""},

		{"another object name than the username", invitation(set("username", "bob")), nil, "metadata.name must be the username"},
		{"an upper-case address", invitation(set("email", "Ada@example.com")), nil, "lower case"},
		{"an address without a domain", invitation(set("email", "ada")), nil, "spec.email"},
		{"an upper-case username", invitation(func(m, s map[string]any) { m["name"], s["username"] = "Ada", "Ada" }), nil, "spec.username"},
		{"a username of two characters", invitation(func(m, s map[string]any) { m["name"], s["username"] = "ab", "ab" }), nil, "spec.username"},
		{"no username", invitation(func(_, s map[string]any) { delete(s, "username") }), nil, "spec.username"},
		{"no email", invitation(func(_, s map[string]any) { delete(s, "email") }), nil, "spec.email"},
		{"no first name", invitation(func(_, s map[string]any) { delete(s, "firstName") }), nil, "spec.firstName"},
		{"an empty last name", invitation(set("lastName", "")), nil, "spec.lastName"},
		{"a group by bare name", invitation(set("groups", []any{"team-a"})), nil, "spec.groups"},
		{"a group path with a slash at the end", invitation(set("groups", []any{"/team-a/"})), nil, "spec.groups"},
		{"a group path with an empty segment", invitation(set("groups", []any{"/team-a//x"})), nil, "spec.groups"},
		{"the root as a group", invitation(set("groups", []any{"/"})), nil, "spec.groups"},
		{"a line break in a group", invitation(set("groups", []any{"/team-a\n"})), nil, "spec.groups"},
		{"twenty-one groups", invitation(set("groups", many(21))), nil, "spec.groups"},

		{"an unchanged update", invitation(nil), invitation(nil), ""},
		{"a changed address", invitation(set("email", "eve@example.com")), invitation(nil), "immutable"},
		{"an added group", invitation(set("groups", []any{"/team-a", "/team-b"})), invitation(nil), "immutable"},
		{"groups added where there were none", invitation(nil), invitation(func(_, s map[string]any) { delete(s, "groups") }), "immutable"},
		{"groups removed", invitation(func(_, s map[string]any) { delete(s, "groups") }), invitation(nil), "immutable"},
		{"a changed last name", invitation(set("lastName", "Other")), invitation(nil), "immutable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := run(c.new, c.old)
			if c.want == "" && got != "" {
				t.Fatalf("want it accepted, refused with %q", got)
			}
			if c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("want a refusal mentioning %q, got %q", c.want, got)
			}
		})
	}
}
