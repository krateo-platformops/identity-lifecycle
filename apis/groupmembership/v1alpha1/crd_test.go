package v1alpha1_test

import (
	"context"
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

// The GroupMembership CRD as the apiserver admits it: the generated manifest passes the apiserver's own CRD validation (CEL compilation
// and the cost budget included), and its CEL rules accept and refuse what they say, run by the apiserver's own CEL validator. No cluster is
// involved.

const crdFile = "identity.krateo.io_groupmemberships.yaml"

func loadCRD(t *testing.T) (*apiextensions.CustomResourceDefinition, *schema.Structural) {
	t.Helper()
	b, err := os.ReadFile("../../../crds/" + crdFile)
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
	return in, s
}

func TestCRDPassesApiserverValidation(t *testing.T) {
	crd, _ := loadCRD(t)
	if errs := validation.ValidateCustomResourceDefinition(context.Background(), crd); len(errs) > 0 {
		t.Fatalf("the apiserver would refuse the GroupMembership CRD:\n%v", errs.ToAggregate())
	}
}

const id = "11111111-2222-3333-4444-555555555555"

// membership is a GroupMembership as a map: spec fields given, status.userId when it is not empty.
func membership(specFields map[string]any, userID string) map[string]any {
	sp := map[string]any{"group": "/org/dev", "identityProvider": map[string]any{"type": "keycloak", "realm": "example"}}
	for k, v := range specFields {
		sp[k] = v
	}
	m := map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "GroupMembership",
		"metadata": map[string]any{"name": "m", "namespace": "ns"}, "spec": sp}
	if userID != "" {
		m["status"] = map[string]any{"userId": userID, "phase": "Member"}
	}
	return m
}

func run(t *testing.T, newObj, oldObj map[string]any) string {
	t.Helper()
	_, s := loadCRD(t)
	v := cel.NewValidator(s, true, celconfig.PerCallLimit)
	var old any
	if oldObj != nil {
		old = oldObj
	}
	errs, _ := v.Validate(context.Background(), field.NewPath(""), s, newObj, old, celconfig.RuntimeCELCostBudget)
	if len(errs) == 0 {
		return ""
	}
	return errs.ToAggregate().Error()
}

const addRefused = "accountId can neither be added to nor removed from an existing membership"

// A membership that has neither username nor accountId takes back the id in its own status.userId, and only that.
func TestAMembershipWithNeitherTakesBackItsOwnAccountID(t *testing.T) {
	old := membership(nil, id)
	if got := run(t, membership(map[string]any{"accountId": id}, id), old); got != "" {
		t.Fatalf("putting back the id of status.userId was refused: %s", got)
	}
}

func TestEverythingElseAboutAccountIDStaysRefused(t *testing.T) {
	other := "99999999-8888-7777-6666-555555555555"
	for _, c := range []struct {
		name        string
		old, update map[string]any
	}{
		{"another id than the one in the status", membership(nil, id), membership(map[string]any{"accountId": other}, id)},
		{"an empty status", membership(nil, ""), membership(map[string]any{"accountId": id}, "")},
		{"a status that names another id", membership(nil, other), membership(map[string]any{"accountId": id}, other)},
		{"adding it to a membership by name", membership(map[string]any{"username": "ada"}, id),
			membership(map[string]any{"username": "ada", "accountId": id}, id)},
		{"adding it to a membership by name, replacing the name", membership(map[string]any{"username": "ada"}, id),
			membership(map[string]any{"accountId": id}, id)},
		{"removing it", membership(map[string]any{"accountId": id}, id), membership(nil, id)},
	} {
		got := run(t, c.update, c.old)
		if !strings.Contains(got, addRefused) {
			t.Errorf("%s: want the refusal, got %q", c.name, got)
		}
	}
}

// Changing an id that is there stays refused by the field's own rule; and a membership with the id both before and after is fine.
func TestAChangedAccountIDStaysRefusedAndAnUnchangedOneIsFine(t *testing.T) {
	withID := membership(map[string]any{"accountId": id}, id)
	if got := run(t, withID, withID); got != "" {
		t.Fatalf("an unchanged membership by account id was refused: %s", got)
	}
	changed := membership(map[string]any{"accountId": "99999999-8888-7777-6666-555555555555"}, id)
	if got := run(t, changed, withID); !strings.Contains(got, "accountId is immutable") {
		t.Fatalf("a changed id: %q", got)
	}
	// a membership by name stays what it was; the other rules of the spec still hold
	byName := membership(map[string]any{"username": "ada"}, id)
	if got := run(t, byName, byName); got != "" {
		t.Fatalf("an unchanged membership by name was refused: %s", got)
	}
	both := membership(map[string]any{"username": "ada", "accountId": id}, "")
	if got := run(t, both, nil); !strings.Contains(got, "give exactly one of username and accountId") {
		t.Fatalf("both on creation: %q", got)
	}
}

// status.userId is bounded (255, as spec.accountId is) so that the rule on the whole object has a bounded cost: an id as long as an
// account id passes, an empty or absent one passes, a longer one does not.
func TestStatusUserIDIsBoundedAndAnEmptyOneStillPasses(t *testing.T) {
	crd, _ := loadCRD(t)
	sv, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	with := func(userID any) map[string]any {
		m := membership(map[string]any{"accountId": id}, "")
		if userID != nil {
			m["status"] = map[string]any{"userId": userID}
		}
		return m
	}
	for name, v := range map[string]any{"absent": nil, "empty": "", "a uuid": id, "255 characters": strings.Repeat("a", 255)} {
		if errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), with(v), sv); len(errs) > 0 {
			t.Errorf("%s was refused: %v", name, errs.ToAggregate())
		}
	}
	if errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), with(strings.Repeat("a", 256)), sv); len(errs) == 0 {
		t.Error("256 characters were accepted")
	}
}
