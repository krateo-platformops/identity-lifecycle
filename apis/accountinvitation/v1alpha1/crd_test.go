package v1alpha1_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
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

// validator returns what the apiserver answers to a create (old nil) or an update: "" when it accepts.
func validator(t *testing.T) func(n, old map[string]any) string {
	t.Helper()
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
	return func(n, o map[string]any) string {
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
}

func TestInvitationRules(t *testing.T) {
	run := validator(t)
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

// The example objects a page is tested with: each is one the apiserver accepts, has no field the kind
// does not know, and together they show every phase and every reason.
func TestExamples(t *testing.T) {
	files, err := filepath.Glob("../../../examples/account-invitation/states/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	run := validator(t)
	phases, reasons := map[string]bool{}, map[prv1.ConditionReason]bool{}
	for _, f := range append(files, "../../../examples/account-invitation/invite.yaml") {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		obj := map[string]any{}
		if err := yaml.Unmarshal(b, &obj); err != nil {
			t.Fatal(err)
		}
		if got := run(obj, nil); got != "" {
			t.Errorf("%s: %s", filepath.Base(f), got)
		}
		inv := v1alpha1.AccountInvitation{}
		if err := yaml.UnmarshalStrict(b, &inv); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
		ready := inv.GetCondition(prv1.TypeReady)
		phases[inv.Status.Phase], reasons[ready.Reason] = true, true
		retried := inv.Status.Phase == v1alpha1.PhaseCreating && slices.Contains([]prv1.ConditionReason{v1alpha1.ReasonMailFailed,
			v1alpha1.ReasonNameCheckUnavailable, v1alpha1.ReasonIdentityProviderUnavailable, v1alpha1.ReasonNameReservationRefused, v1alpha1.ReasonGroupNotFound, v1alpha1.ReasonUserIDMismatch}, ready.Reason)
		if retried != (inv.Status.NextAttemptAt != nil) {
			t.Errorf("%s: a next attempt goes with a step that is tried again, and only with that", filepath.Base(f))
		}
		// The finalizer is set right before the account is created: without an account, a failed
		// invitation can be deleted and replaced at once. A deletion under way has it. The first
		// sign-in takes it off.
		open := inv.Status.KeycloakUserID != "" && inv.Status.Phase != v1alpha1.PhaseSignedIn
		if (len(inv.Finalizers) > 0) != (open || inv.DeletionTimestamp != nil) {
			t.Errorf("%s: a finalizer goes with an account nobody has signed in to, and only with that", filepath.Base(f))
		}
	}
	for _, p := range []string{v1alpha1.PhaseCreating, v1alpha1.PhaseMailSent, v1alpha1.PhaseSignedIn, v1alpha1.PhaseFailed, v1alpha1.PhaseWithdrawn} {
		if !phases[p] {
			t.Errorf("no example with phase %s", p)
		}
	}
	for _, r := range []prv1.ConditionReason{v1alpha1.ReasonNotAttributed, v1alpha1.ReasonUsernameTaken, v1alpha1.ReasonInvalidUsername,
		v1alpha1.ReasonEmailAlreadyUsed, v1alpha1.ReasonGroupNotFound, v1alpha1.ReasonGroupNotAllowed, v1alpha1.ReasonMailFailed,
		v1alpha1.ReasonNameCheckUnavailable, v1alpha1.ReasonIdentityProviderUnavailable, v1alpha1.ReasonNameReservationRefused, v1alpha1.ReasonUserIDMismatch} {
		if !reasons[r] {
			t.Errorf("no example with reason %s", r)
		}
	}
}
