// Package chartpolicy evaluates the CEL of the chart's admission policies
// against requests, so that a validation that is written wrong (or removed)
// fails a test and not only a live cluster. It renders the chart with helm
// and skips when helm is not installed.
package chartpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
	"sigs.k8s.io/yaml"
)

type policy struct {
	Kind string `json:"kind"`
	Meta struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Variables []struct {
			Name       string `json:"name"`
			Expression string `json:"expression"`
		} `json:"variables"`
		Validations []struct {
			Expression string `json:"expression"`
			Message    string `json:"message"`
			// MessageExpression is evaluated when there is no Message (the native policies).
			MessageExpression string `json:"messageExpression"`
		} `json:"validations"`
	} `json:"spec"`
}

// render returns the decided-by validating policy as the chart renders it.
func render(t *testing.T) policy {
	t.Helper()
	return renderPolicy(t, "-access-request-decided-by", "accessRequest.deciders.groups={admins}")
}

// chartArgs is the start of the helm command that renders the chart with accessRequest on (a copy of the chart with its placeholder
// version replaced); it skips the test when helm is not installed.
func chartArgs(t *testing.T) []string {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	src, err := filepath.Abs("../../helm/identity-lifecycle")
	if err != nil {
		t.Fatal(err)
	}
	// The chart's version is a placeholder the release replaces.
	dir := t.TempDir()
	if out, err := exec.Command("cp", "-R", src, dir).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v %s", err, out)
	}
	chart := filepath.Join(dir, "identity-lifecycle")
	for _, f := range []string{"Chart.yaml", "values.yaml"} {
		b, _ := os.ReadFile(filepath.Join(chart, f))
		if err := os.WriteFile(filepath.Join(chart, f), []byte(strings.ReplaceAll(string(b), "CHART_VERSION", "0.0.0")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"template", "il", chart, "--namespace", "krateo-system",
		// GroupMemberships stay on, as in production: the chart requires the KOG configuration they are written with.
		"--set", "groupMemberships.kog.configurationRef.name=keycloak-admin",
		"--set", "groupMemberships.kog.configurationRef.namespace=krateo-system",
		"--set", "accessRequest.enabled=true",
		"--set", "accessRequest.authn.usernameCheckCRDVerified=true",
		"--set", "accessRequest.keycloak.url=https://kc.example.com",
		"--set", "accessRequest.keycloak.realm=krateo",
		"--set", "accessRequest.keycloak.issuer=https://kc.example.com/realms/krateo",
		"--set", "accessRequest.keycloak.clientId=il",
		"--set", "accessRequest.keycloak.clientSecretRef.name=kc",
		"--set", "accessRequest.keycloak.clientSecretRef.key=secret",
		"--set", "accessRequest.confirmation.linkBaseUrl=https://cmp.example.com/request-access/confirm",
		"--set", "accessRequest.smtp.mailbox=noreply@example.com",
		"--set", "accessRequest.smtp.host=smtp.example.com",
		"--set", "accessRequest.smtp.clientId=app",
		"--set", "accessRequest.smtp.token.url=https://idp.example.com/oauth2/token",
		"--set", "accessRequest.smtp.token.scope=smtp.send",
	}
}

// renderPolicy returns the validating policy whose name ends in suffix, from the chart rendered
// with accessRequest on and the given extra --set values.
func renderPolicy(t *testing.T, suffix string, sets ...string) policy {
	t.Helper()
	args := chartArgs(t)
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, doc := range strings.Split(string(out), "\n---\n") {
		var p policy
		if yaml.Unmarshal([]byte(doc), &p) == nil && (p.Kind == "NamespacedValidatingPolicy" || p.Kind == "ValidatingAdmissionPolicy") && strings.HasSuffix(p.Meta.Name, suffix) &&
			!strings.Contains(p.Meta.Name, "agent-client") {
			return p
		}
	}
	t.Fatalf("the validating policy *%s is not rendered", suffix)
	return policy{}
}

// admit evaluates the policy as Kyverno does: the variables in order (each
// may use the ones before it), then every validation. It returns the
// messages of the validations that are false.
func (p policy) admit(t *testing.T, req, object, oldObject map[string]any) []string {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("request", cel.DynType),
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)),
		ext.Strings(), // lowerAscii and replace, which Kyverno's environment has too
	)
	if err != nil {
		t.Fatal(err)
	}
	eval := func(expr string, act map[string]any) any {
		ast, iss := env.Compile(expr)
		if iss.Err() != nil {
			t.Fatalf("compile %q: %v", expr, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatal(err)
		}
		v, _, err := prg.Eval(act)
		if err != nil {
			t.Fatalf("eval %q: %v", expr, err)
		}
		return v.Value()
	}
	act := map[string]any{"request": req, "object": object, "oldObject": oldObject, "variables": map[string]any{}}
	if oldObject == nil {
		act["oldObject"] = nil // null in CEL, as the API server gives it at a create; a nil map would be an empty object
	}
	vars := act["variables"].(map[string]any)
	for _, v := range p.Spec.Variables {
		vars[v.Name] = eval(v.Expression, act)
	}
	var refused []string
	for _, v := range p.Spec.Validations {
		if ok, _ := eval(v.Expression, act).(bool); !ok {
			msg := v.Message
			if msg == "" {
				msg, _ = eval(v.MessageExpression, act).(string)
			}
			refused = append(refused, msg)
		}
	}
	return refused
}

func ar(decision, reason string, ann map[string]any) map[string]any {
	spec := map[string]any{"decision": decision}
	if reason != "" {
		spec["rejectReason"] = reason
	}
	meta := map[string]any{"name": "ar"}
	if ann != nil {
		meta["annotations"] = ann
	}
	return map[string]any{"metadata": meta, "spec": spec}
}

func stamp(user, decision string) map[string]any {
	return map[string]any{"access.krateo.io/decided-by": user, "access.krateo.io/decided-value": decision}
}

func request(op, user string, groups ...string) map[string]any {
	g := make([]any, len(groups))
	for i, v := range groups {
		g[i] = v
	}
	return map[string]any{"operation": op, "userInfo": map[string]any{"username": user, "groups": g}}
}

// TestRejectReasonAdmission is the rule set of spec.rejectReason, evaluated on
// the rendered policy: never filed with one; set only with the decision to
// Rejected, by a decider; empty for any other decision; never changed alone.
func TestRejectReasonAdmission(t *testing.T) {
	p := render(t)
	const reasonMsg = "rejectReason"
	decider := request("UPDATE", "alice", "admins")
	other := request("UPDATE", "mallory", "users")
	reject := func(reason string) map[string]any { return ar("Rejected", reason, stamp("alice", "Rejected")) }
	pending := ar("Pending", "", nil)

	cases := []struct {
		name         string
		req          map[string]any
		object, old  map[string]any
		wantRefusals []string // substrings; empty: admitted
	}{
		{"a decider rejects with a reason", decider, reject("not supported"), pending, nil},
		{"a decider rejects without a reason", decider, reject(""), pending, nil},
		{"an update that changes nothing keeps the reason", decider, reject("not supported"), reject("not supported"), nil},
		{"a request is filed without one", request("CREATE", "intake"), ar("Pending", "", nil), nil, nil},

		// Negative controls: each is refused, and by the rejectReason rule.
		{"filed with a reason (CREATE)", request("CREATE", "intake"), ar("Pending", "sneaky", nil), nil, []string{"filed without spec.rejectReason", "only while spec.decision is Rejected"}},
		{"filed already Rejected with a reason (CREATE)", request("CREATE", "intake"), ar("Rejected", "sneaky", nil), nil, []string{"filed without spec.rejectReason"}},
		{"a reason on an approval", decider, ar("Approved", "because", stamp("alice", "Approved")), pending, []string{"only while spec.decision is Rejected"}},
		{"a reason on a Pending request", decider, ar("Pending", "because", nil), pending, []string{"only while spec.decision is Rejected"}},
		{"a non-decider sets a reason with the rejection", other, ar("Rejected", "x", stamp("mallory", "Rejected")), pending, []string{reasonMsg}},
		{"a ServiceAccount sets a reason with the rejection", request("UPDATE", "system:serviceaccount:ns:sa", "admins"), ar("Rejected", "x", stamp("system:serviceaccount:ns:sa", "Rejected")), pending, []string{reasonMsg}},
		{"a reason added to a Rejected request without a decision change", decider, reject("late edit"), reject(""), []string{"changes only in the update that changes spec.decision"}},
		{"a reason changed on a Rejected request", decider, reject("edited"), reject("original"), []string{"changes only in the update that changes spec.decision"}},
		{"a reason removed from a Rejected request", decider, reject(""), reject("original"), []string{"changes only in the update that changes spec.decision"}},
		{"a non-decider edits the reason of a Rejected request", other, reject("edited"), reject("original"), []string{"changes only in the update that changes spec.decision"}},
		{"approving after a rejection keeps the reason", decider, ar("Approved", "original", stamp("alice", "Approved")), reject("original"), []string{"only while spec.decision is Rejected"}},

		// The decision may move away from Rejected when the reason goes with it.
		{"approving after a rejection clears the reason", decider, ar("Approved", "", stamp("alice", "Approved")), reject("original"), nil},
	}
	// A DELETE has no object: the reason variables must still evaluate, and the reason rules must not refuse it.
	cases = append(cases, []struct {
		name         string
		req          map[string]any
		object, old  map[string]any
		wantRefusals []string
	}{
		{"a decider deletes a Rejected request that carries a reason", request("DELETE", "alice", "admins"), nil, reject("because"), nil},
		{"a decider deletes a Pending request: refused by the delete rule, not the reason rules", request("DELETE", "alice", "admins"), nil, pending, []string{"deletes only a Rejected"}},
	}...)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := p.admit(t, c.req, c.object, c.old)
			if len(c.wantRefusals) == 0 {
				if len(got) != 0 {
					t.Fatalf("want it admitted, refused with %q", got)
				}
				return
			}
			if len(got) == 0 {
				t.Fatal("want it refused, it was admitted")
			}
			for _, want := range c.wantRefusals {
				found := false
				for _, m := range got {
					found = found || strings.Contains(m, want)
				}
				if !found {
					t.Fatalf("want a refusal mentioning %q, got %q", want, got)
				}
			}
		})
	}
}
