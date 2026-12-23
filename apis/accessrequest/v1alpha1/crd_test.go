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

// The AccessRequest CRD as the apiserver admits it: the generated manifest
// passes the apiserver's own CRD validation (CEL compilation and the cost
// budget included), and its CEL rules accept and refuse what they say, run by
// the apiserver's own CEL validator. No cluster is involved.

func loadCRD(t *testing.T) (*apiextensions.CustomResourceDefinition, *schema.Structural) {
	return loadCRDFile(t, "identity.krateo.io_accessrequests.yaml")
}

func loadCRDFile(t *testing.T, file string) (*apiextensions.CustomResourceDefinition, *schema.Structural) {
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
	// One version: the internal form holds its schema at the top level.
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
	for _, f := range []string{"identity.krateo.io_accessrequests.yaml", "identity.krateo.io_accessrequestsubmissions.yaml",
		"identity.krateo.io_accessrequestconfirmations.yaml"} {
		crd, _ := loadCRDFile(t, f)
		if errs := validation.ValidateCustomResourceDefinition(context.Background(), crd); len(errs) > 0 {
			t.Fatalf("the apiserver would refuse %s:\n%v", f, errs.ToAggregate())
		}
	}
}

// The submission and the confirmation are immutable, and the shapes hold.
func TestSubmissionAndConfirmationRules(t *testing.T) {
	_, ss := loadCRDFile(t, "identity.krateo.io_accessrequestsubmissions.yaml")
	sub := func() map[string]any {
		m := spec()
		delete(m, "decision")
		delete(m, "username") // chosen on the confirmation page
		return m
	}
	v := cel.NewValidator(ss, true, celconfig.PerCallLimit)
	run := func(n, o map[string]any) string {
		var old any
		if o != nil {
			old = obj(o)
		}
		errs, _ := v.Validate(context.Background(), field.NewPath(""), ss, obj(n), old, celconfig.RuntimeCELCostBudget)
		if len(errs) == 0 {
			return ""
		}
		return errs.ToAggregate().Error()
	}
	if got := run(sub(), nil); got != "" {
		t.Fatalf("create refused: %s", got)
	}
	changed := sub()
	changed["company"] = "Changed"
	if got := run(changed, sub()); !strings.Contains(got, "a submission is immutable") {
		t.Fatalf("a changed submission: %q", got)
	}
	ag := sub()
	ag["source"] = "agentiko.eu"
	if got := run(ag, nil); !strings.Contains(got, "hubspotContactId is required") {
		t.Fatalf("agentiko.eu without a contact: %q", got)
	}

	crd, cs := loadCRDFile(t, "identity.krateo.io_accessrequestconfirmations.yaml")
	sv, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	good := strings.Repeat("ab", 32)
	confSpec := func() map[string]any {
		return map[string]any{"submission": "sub-" + strings.Repeat("0f", 16), "tokenHash": good, "username": "ada"}
	}
	conf := func(sp map[string]any) map[string]any {
		return map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccessRequestConfirmation",
			"metadata": map[string]any{"name": "c-" + strings.Repeat("1a", 16), "namespace": "ns"}, "spec": sp}
	}
	if errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), conf(confSpec()), sv); len(errs) > 0 {
		t.Fatalf("a valid confirmation refused: %v", errs.ToAggregate())
	}
	for field_, bads := range map[string][]any{
		"tokenHash":  {"not-a-hash", strings.Repeat("AB", 32), strings.Repeat("a", 63)},
		"submission": {"ar-" + strings.Repeat("0f", 16), "sub-x", "sub-" + strings.Repeat("0F", 16)},
		"username":   {"Ada", "ab", strings.Repeat("a", 57), "a_b", "ada-"},
	} {
		for _, bad := range bads {
			sp := confSpec()
			sp[field_] = bad
			if errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), conf(sp), sv); len(errs) == 0 {
				t.Fatalf("%s %q accepted", field_, bad)
			}
		}
	}
	cv := cel.NewValidator(cs, true, celconfig.PerCallLimit)
	for field_, v := range map[string]any{"tokenHash": strings.Repeat("cd", 32), "username": "eve", "final": true} {
		sp := confSpec()
		sp[field_] = v
		errs, _ := cv.Validate(context.Background(), field.NewPath(""), cs, conf(sp), conf(confSpec()), celconfig.RuntimeCELCostBudget)
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), "a confirmation is immutable") {
			t.Fatalf("a changed %s: %v", field_, errs.ToAggregate())
		}
	}
	// A resend carries the submission only; a check or a submit needs a token and a username.
	create := func(sp map[string]any) error {
		errs, _ := cv.Validate(context.Background(), field.NewPath(""), cs, conf(sp), nil, celconfig.RuntimeCELCostBudget)
		return errs.ToAggregate()
	}
	subName := "sub-" + strings.Repeat("0f", 16)
	for name, tc := range map[string]struct {
		spec map[string]any
		ok   bool
	}{
		"resend alone":              {map[string]any{"submission": subName, "resend": true}, true},
		"resend with a token":       {map[string]any{"submission": subName, "resend": true, "tokenHash": good}, false},
		"resend with a username":    {map[string]any{"submission": subName, "resend": true, "username": "ada"}, false},
		"resend that is final":      {map[string]any{"submission": subName, "resend": true, "final": true}, false},
		"check without a token":     {map[string]any{"submission": subName, "username": "ada"}, false},
		"check without a username":  {map[string]any{"submission": subName, "tokenHash": good}, false},
		"check":                     {confSpec(), true},
		"resend false is a check":   {map[string]any{"submission": subName, "resend": false}, false},
		"resend false with a token": {map[string]any{"submission": subName, "resend": false, "tokenHash": good, "username": "ada"}, true},
	} {
		if err := create(tc.spec); (err == nil) != tc.ok {
			t.Fatalf("%s: ok=%v, got %v", name, tc.ok, err)
		}
	}
	_ = crd
}

func spec() map[string]any {
	return map[string]any{
		"firstName": "Ada", "lastName": "Lovelace", "email": "ada@example.com", "company": "AE",
		"country": "GB", "username": "ada", "useCase": "evaluate", "consentProcessing": true,
		"source": "portal", "decision": "Pending",
	}
}

func obj(s map[string]any) map[string]any {
	return map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": "AccessRequest",
		"metadata": map[string]any{"name": "ar", "namespace": "ns"}, "spec": s}
}

func validate(t *testing.T, s *schema.Structural, newSpec, oldSpec map[string]any) field.ErrorList {
	t.Helper()
	v := cel.NewValidator(s, true, celconfig.PerCallLimit)
	var old any
	if oldSpec != nil {
		old = obj(oldSpec)
	}
	errs, _ := v.Validate(context.Background(), field.NewPath(""), s, obj(newSpec), old, celconfig.RuntimeCELCostBudget)
	return errs
}

func TestCRDRules(t *testing.T) {
	_, s := loadCRD(t)
	with := func(kv ...any) map[string]any {
		m := spec()
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
			} else {
				m[kv[i].(string)] = kv[i+1]
			}
		}
		return m
	}
	cases := []struct {
		name     string
		new, old map[string]any
		want     string // "" accepted, else a substring of the refusal
	}{
		{"create", spec(), nil, ""},
		{"create without consent", with("consentProcessing", false), nil, "consentProcessing must be true"},
		{"agentiko.eu without contact", with("source", "agentiko.eu"), nil, "hubspotContactId is required"},
		{"agentiko.eu with contact", with("source", "agentiko.eu", "hubspotContactId", "1"), nil, ""},
		{"approve", with("decision", "Approved"), spec(), ""},
		{"reject", with("decision", "Rejected"), spec(), ""},
		{"approved to rejected", with("decision", "Rejected"), with("decision", "Approved"), ""},
		{"back to Pending", spec(), with("decision", "Approved"), "cannot be reset to Pending"},
		{"username change", with("username", "eve"), spec(), "only spec.decision may change"},
		{"email change with approval", with("email", "eve@example.com", "decision", "Approved"), spec(), "only spec.decision may change"},
		{"phone added", with("phone", "+441234567890"), spec(), "only spec.decision may change"},
		{"phone removed", spec(), with("phone", "+441234567890"), "only spec.decision may change"},
		{"newsletter flipped", with("consentNewsletter", true), spec(), "only spec.decision may change"},
		{"submissionUID changed", with("submissionUID", testSubmissionUID(1)), with("submissionUID", testSubmissionUID(2)), "only spec.decision may change"},
		{"submissionUID added", with("submissionUID", testSubmissionUID(1)), spec(), "only spec.decision may change"},
		{"submissionUID removed", spec(), with("submissionUID", testSubmissionUID(1)), "only spec.decision may change"},
		{"decided, submissionUID kept", with("submissionUID", testSubmissionUID(1), "decision", "Approved"), with("submissionUID", testSubmissionUID(1)), ""},
		{"approve with a prior-trial choice", with("decision", "Approved", "priorTrialChoice", "newTrial"), spec(), ""},
		{"choice added after the approval", with("decision", "Approved", "priorTrialChoice", "standard"), with("decision", "Approved"), ""},
		{"choice on a Pending request", with("priorTrialChoice", "newTrial"), spec(), "part of an approval"},
		{"choice changed once set", with("decision", "Approved", "priorTrialChoice", "standard"), with("decision", "Approved", "priorTrialChoice", "newTrial"), "cannot be changed or removed"},
		{"choice removed once set", with("decision", "Approved"), with("decision", "Approved", "priorTrialChoice", "newTrial"), "cannot be changed or removed"},
		{"choice kept when the approval is withdrawn to Rejected", with("decision", "Rejected", "priorTrialChoice", "newTrial"), with("decision", "Approved", "priorTrialChoice", "newTrial"), ""},
		{"choice with an unchanged choice and another field", with("decision", "Approved", "priorTrialChoice", "newTrial", "company", "X"), with("decision", "Approved", "priorTrialChoice", "newTrial"), "only spec.decision may change"},
		{"reject with a reason", with("decision", "Rejected", "rejectReason", "outside the supported regions"), spec(), ""},
		{"a 500-character reason", with("decision", "Rejected", "rejectReason", strings.Repeat("x", 500)), spec(), ""},
		{"a reason is not a change to another field", with("decision", "Rejected", "rejectReason", "r", "company", "X"), spec(), "only spec.decision may change"},
		{"newsletter false = absent", with("consentNewsletter", false), spec(), ""},
		{"consent recorded at creation", with("consent", testConsent(false)), nil, ""},
		{"consent with a newsletter record", with("consent", testConsent(true), "consentNewsletter", true), nil, ""},
		{"newsletter record without the newsletter consent", with("consent", testConsent(true)), nil, "present exactly when consentNewsletter is true"},
		{"newsletter consent without its record", with("consent", testConsent(false), "consentNewsletter", true), nil, "present exactly when consentNewsletter is true"},
		{"a request without a record stays valid", with("consentNewsletter", true), nil, ""},
		{"consent kept through a decision", with("consent", testConsent(false), "decision", "Approved"), with("consent", testConsent(false)), ""},
		{"consent added later", with("consent", testConsent(false)), spec(), "only spec.decision may change"},
		{"consent removed", spec(), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent version changed", with("consent", testConsentVersion("2027-01/en")), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent fingerprint changed", with("consent", testConsentSHA(strings.Repeat("b", 64))), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent time changed", with("consent", testConsentAt("2026-12-25T10:00:00Z")), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent changed with an approval", with("consent", testConsentVersion("2027-01/en"), "decision", "Approved"), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent kind changed", with("consent", testConsentKind("consent")), with("consent", testConsent(false)), "only spec.decision may change"},
		{"consent kind removed", with("consent", testConsentKind("")), with("consent", testConsent(false)), "only spec.decision may change"},
		{"contact changed", with("source", "agentiko.eu", "hubspotContactId", "2"), with("source", "agentiko.eu", "hubspotContactId", "1"), "only spec.decision may change"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := validate(t, s, c.new, c.old)
			switch {
			case c.want == "" && len(errs) > 0:
				t.Fatalf("refused: %v", errs.ToAggregate())
			case c.want != "" && !strings.Contains(errs.ToAggregate().Error(), c.want):
				t.Fatalf("want a refusal naming %q, got %v", c.want, errs.ToAggregate())
			}
		})
	}
}

// TestCRDUsernameShape: the CRD enforces the username's shape (the tenant cap
// and the DNS label; the length and pattern of naming), through the
// apiserver's own OpenAPI validator, so a direct create cannot bypass the
// intake. Reserved names are not repeated in the CRD: the controller refuses
// them at approval (naming.CheckUsername).
func TestCRDUsernameShape(t *testing.T) {
	crd, _ := loadCRD(t)
	v, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"ada": true, "ada-lovelace": true, "a1b": true, strings.Repeat("a", 56): true,
		"ab": false, strings.Repeat("a", 57): false, "Ada": false, "a_b": false, "a.b": false,
		"-ada": false, "ada-": false, "krateo:x": false, "": false,
	} {
		s := spec()
		s["username"] = name
		errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), obj(s), v)
		if (len(errs) == 0) != want {
			t.Errorf("username %q: accepted=%v, want %v (%v)", name, len(errs) == 0, want, errs.ToAggregate())
		}
	}
}

// testSubmissionUID is a UID made at run time (a literal UUID reads as a
// secret to the scan).
func testSubmissionUID(n int) string {
	return fmt.Sprintf("%08x-0000-4000-8000-%012x", n, n)
}

// TestCRDPriorTrialChoiceEnum: spec.priorTrialChoice is newTrial or standard,
// and nothing else, through the apiserver's own OpenAPI validator.
func TestCRDPriorTrialChoiceEnum(t *testing.T) {
	crd, _ := loadCRD(t)
	v, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	for choice, want := range map[string]bool{"newTrial": true, "standard": true, "": false, "NewTrial": false, "premium": false, "none": false} {
		s := spec()
		s["decision"] = "Approved"
		s["priorTrialChoice"] = choice
		errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), obj(s), v)
		if (len(errs) == 0) != want {
			t.Errorf("priorTrialChoice %q: accepted=%v, want %v (%v)", choice, len(errs) == 0, want, errs.ToAggregate())
		}
	}
	if errs := apiservervalidation.ValidateCustomResource(field.NewPath(""), obj(spec()), v); len(errs) > 0 {
		t.Errorf("a request without a choice must stay valid: %v", errs.ToAggregate())
	}
}

// The reason is plain text of at most 500 characters: the schema says so
// (the CEL harness above does not evaluate schema keywords).
func TestRejectReasonSchema(t *testing.T) {
	_, s := loadCRD(t)
	p, ok := s.Properties["spec"].Properties["rejectReason"]
	if !ok {
		t.Fatal("spec.rejectReason is missing from the CRD")
	}
	if p.Type != "string" || p.ValueValidation == nil || p.ValueValidation.MaxLength == nil || *p.ValueValidation.MaxLength != 500 {
		t.Fatalf("want a string with maxLength 500, got %+v", p)
	}
	for _, r := range s.Properties["spec"].ValueValidation.Required {
		if r == "rejectReason" {
			t.Fatal("spec.rejectReason is optional")
		}
	}
}

func testConsentRecord(version, sha, at string) map[string]any {
	return map[string]any{"version": version, "sha256": sha, "at": at}
}

// testConsent is a consent record: processing, and the newsletter one when asked.
func testConsent(newsletter bool) map[string]any {
	c := map[string]any{"processing": testConsentRecord("2026-12/en", strings.Repeat("a", 64), "2026-12-24T10:00:00Z")}
	c["processing"].(map[string]any)["kind"] = "notice"
	if newsletter {
		c["newsletter"] = testConsentRecord("2026-12/en", strings.Repeat("c", 64), "2026-12-24T10:00:00Z")
	}
	return c
}

func testConsentVersion(v string) map[string]any {
	return map[string]any{"processing": testConsentRecord(v, strings.Repeat("a", 64), "2026-12-24T10:00:00Z")}
}

func testConsentSHA(h string) map[string]any {
	return map[string]any{"processing": testConsentRecord("2026-12/en", h, "2026-12-24T10:00:00Z")}
}

func testConsentAt(at string) map[string]any {
	return map[string]any{"processing": testConsentRecord("2026-12/en", strings.Repeat("a", 64), at)}
}

func testConsentKind(k string) map[string]any {
	r := testConsentRecord("2026-12/en", strings.Repeat("a", 64), "2026-12-24T10:00:00Z")
	if k != "" {
		r["kind"] = k
	}
	return map[string]any{"processing": r}
}
