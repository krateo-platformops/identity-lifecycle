package chartpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"sigs.k8s.io/yaml"
)

// The group-management admission policies (a MutatingPolicy that stamps, a ValidatingPolicy that enforces),
// evaluated as the chart renders them. The CEL environment is Kyverno's as far as the policies use it: the
// standard library, string() of dyn fields, time.now() (kyverno sdk libs/time, in the MutatingPolicy environment
// since Kyverno 1.19) and resource.List() (sdk libs/resource) which the test answers from a fixture.

const gmValues = `
groupMemberships:
  kog:
    configurationRef: {name: keycloak-admin, namespace: krateo-system}
groupManagement:
  enabled: true
  namespace: krateo-system
  realm: krateo
  identityProvider:
    url: https://kc.example.com
    clientId: il
    clientSecretRef: {name: kc, key: secret}
  classes:
    privileged: ["/admins", "/tenants"]
    platform: ["/ops", "/areas/*"]
  administrators:
    groups: ["/admins"]
    users: ["ada"]
  trustedWriters:
    serviceAccounts:
      - {namespace: krateo-system, namePrefix: exampleapps-v}
      - {namespace: krateo-system, namePrefix: composition-realm-v}
    users: ["installer"]
    groups: ["/installers"]
`

type gmPolicy struct {
	Kind string `json:"kind"`
	Spec struct {
		MatchConditions []struct {
			Name       string `json:"name"`
			Expression string `json:"expression"`
		} `json:"matchConditions"`
		Variables []struct {
			Name       string `json:"name"`
			Expression string `json:"expression"`
		} `json:"variables"`
		Validations []struct {
			Expression string `json:"expression"`
			Message    string `json:"message"`
		} `json:"validations"`
		MatchConstraints struct {
			ResourceRules []struct {
				Resources  []string `json:"resources"`
				Operations []string `json:"operations"`
			} `json:"resourceRules"`
		} `json:"matchConstraints"`
	} `json:"spec"`
}

var fixedNow = time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)

// scopeFixture is what resource.List answers: the GroupScope items of the namespace.
type scopeFixture []map[string]any

func renderGM(t *testing.T, values string) (mut, val gmPolicy, docs []map[string]any) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	src, err := filepath.Abs("../../helm/identity-lifecycle")
	if err != nil {
		t.Fatal(err)
	}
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
	vf := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(vf, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("helm", "template", "il", chart, "--namespace", "krateo-system", "-f", vf, "-s", "templates/groupmanagement.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, doc := range strings.Split(string(out), "\n---\n") {
		var p gmPolicy
		if yaml.Unmarshal([]byte(doc), &p) != nil {
			continue
		}
		var m map[string]any
		_ = yaml.Unmarshal([]byte(doc), &m)
		if m != nil {
			docs = append(docs, m)
		}
		switch p.Kind {
		case "MutatingPolicy":
			mut = p
		case "ValidatingPolicy":
			val = p
		}
	}
	if mut.Kind == "" || val.Kind == "" {
		t.Fatal("the group-management policies are not rendered")
	}
	return
}

func gmEnv(t *testing.T, scopes scopeFixture) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("request", cel.DynType),
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		cel.Variable("resource", cel.DynType),
		cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)),
		cel.Function("time.now", cel.Overload("time_now", []*cel.Type{}, cel.TimestampType,
			cel.FunctionBinding(func(...ref.Val) ref.Val { return types.Timestamp{Time: fixedNow} }))),
		cel.Function("List", cel.MemberOverload("resource_list", []*cel.Type{cel.DynType, cel.StringType, cel.StringType, cel.StringType}, cel.DynType,
			cel.FunctionBinding(func(args ...ref.Val) ref.Val {
				items := make([]any, 0, len(scopes))
				for _, s := range scopes {
					items = append(items, s)
				}
				return types.DefaultTypeAdapter.NativeToValue(map[string]any{"items": items})
			}))),
	)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func gmEval(t *testing.T, env *cel.Env, expr string, act map[string]any) any {
	t.Helper()
	return gmEvalVal(t, env, expr, act).Value()
}

// gmEvalVal keeps the CEL value, so that a variable handed to the next expression is not converted on the way.
func gmEvalVal(t *testing.T, env *cel.Env, expr string, act map[string]any) ref.Val {
	t.Helper()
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
	return v
}

type gmRig struct {
	t      *testing.T
	mut    gmPolicy
	val    gmPolicy
	scopes scopeFixture
}

func newRig(t *testing.T) *gmRig {
	mut, val, _ := renderGM(t, gmValues)
	return &gmRig{t: t, mut: mut, val: val, scopes: platformScope()}
}

func platformScope() scopeFixture {
	return scopeFixture{{
		"metadata": map[string]any{"name": "default"},
		"status": map[string]any{
			"topLevel": true, "parents": []any{},
			"identityProviders": []any{map[string]any{"name": "upstream-oidc", "displayName": "Upstream"}, map[string]any{"name": "upstream-saml", "displayName": "saml"}},
		},
	}}
}

// conditions reports whether every matchCondition holds.
func (r *gmRig) conditions(p gmPolicy, act map[string]any) bool {
	env := gmEnv(r.t, r.scopes)
	for _, c := range p.Spec.MatchConditions {
		if ok, _ := gmEval(r.t, env, c.Expression, act).(bool); !ok {
			return false
		}
	}
	return true
}

func (r *gmRig) matches(p gmPolicy, req map[string]any) bool {
	op, _ := req["operation"].(string)
	res, _ := req["resource"].(string)
	for _, rr := range p.Spec.MatchConstraints.ResourceRules {
		okOp := false
		for _, o := range rr.Operations {
			okOp = okOp || o == op
		}
		okRes := false
		for _, x := range rr.Resources {
			okRes = okRes || x == res
		}
		if okOp && okRes {
			return true
		}
	}
	return false
}

// stamps runs the MutatingPolicy on the request and returns the annotations it adds (nil when it does not apply).
func (r *gmRig) stamps(req, object, old map[string]any) map[string]any {
	if !r.matches(r.mut, req) {
		return nil
	}
	act := map[string]any{"request": req, "object": object, "oldObject": old, "resource": "ctx", "variables": map[string]any{}}
	if !r.conditions(r.mut, act) {
		return nil
	}
	env := gmEnv(r.t, r.scopes)
	vars := act["variables"].(map[string]any)
	for _, v := range r.mut.Spec.Variables {
		vars[v.Name] = gmEvalVal(r.t, env, v.Expression, act)
	}
	native, err := vars["stamps"].(ref.Val).ConvertToNative(reflect.TypeOf(map[string]any{}))
	if err != nil {
		r.t.Fatal(err)
	}
	return native.(map[string]any)
}

func withAnnotations(o map[string]any, ann map[string]any) map[string]any {
	if o == nil || len(ann) == 0 {
		return o
	}
	c := deepCopyMap(o)
	md := c["metadata"].(map[string]any)
	cur, _ := md["annotations"].(map[string]any)
	if cur == nil {
		cur = map[string]any{}
	}
	for k, v := range ann {
		cur[k] = v
	}
	md["annotations"] = cur
	return c
}

func deepCopyMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			out[k] = deepCopyMap(x)
		case []any:
			c := make([]any, len(x))
			for i, e := range x {
				if em, ok := e.(map[string]any); ok {
					c[i] = deepCopyMap(em)
				} else {
					c[i] = e
				}
			}
			out[k] = c
		default:
			out[k] = v
		}
	}
	return out
}

// admit runs the admission chain: the mutation, then the validation of the mutated object. It returns the
// refusals (messages), empty when admitted or when the policy does not apply (a trusted writer).
func (r *gmRig) admit(req, object, old map[string]any) []string {
	r.t.Helper()
	object = withAnnotations(object, r.stamps(req, object, old))
	if !r.matches(r.val, req) {
		return nil
	}
	act := map[string]any{"request": req, "object": object, "oldObject": old, "resource": "ctx", "variables": map[string]any{}}
	if !r.conditions(r.val, act) {
		return nil
	}
	env := gmEnv(r.t, r.scopes)
	vars := act["variables"].(map[string]any)
	for _, v := range r.val.Spec.Variables {
		vars[v.Name] = gmEvalVal(r.t, env, v.Expression, act)
	}
	var refused []string
	for _, v := range r.val.Spec.Validations {
		if ok, _ := gmEval(r.t, env, v.Expression, act).(bool); !ok {
			refused = append(refused, v.Message)
		}
	}
	return refused
}

// ---- fixtures -------------------------------------------------------------------------------------------------

func gmReq(op, resource, kind, ns, user string, groups ...string) map[string]any {
	g := make([]any, len(groups))
	for i, v := range groups {
		g[i] = v
	}
	return map[string]any{"operation": op, "resource": resource, "namespace": ns,
		"kind": map[string]any{"kind": kind}, "userInfo": map[string]any{"username": user, "groups": g}}
}

func withSub(req map[string]any, sub string) map[string]any {
	c := deepCopyMap(req)
	c["subResource"] = sub
	c["resource"] = c["resource"].(string) + "/" + sub
	return c
}

func obj(kind, ns, name string, spec map[string]any, meta ...map[string]any) map[string]any {
	md := map[string]any{"name": name, "namespace": ns}
	for _, m := range meta {
		for k, v := range m {
			md[k] = v
		}
	}
	return map[string]any{"apiVersion": "identity.krateo.io/v1alpha1", "kind": kind, "metadata": md, "spec": spec}
}

func userGroup(ns, parent, name string, extra ...map[string]any) map[string]any {
	sp := map[string]any{"parent": parent, "name": name, "state": "Present"}
	return obj("UserGroup", ns, "g", sp, extra...)
}

func rule(ns, group, provider string, includeParents bool) map[string]any {
	return obj("GroupMappingRule", ns, "r", map[string]any{"group": group, "identityProvider": provider, "attribute": "team", "value": "dev",
		"includeParents": includeParents, "state": "Present"})
}

func membership(ns, user, group, realm string) map[string]any {
	return obj("GroupMembership", ns, "m", map[string]any{"username": user, "group": group, "state": "Present",
		"identityProvider": map[string]any{"realm": realm}})
}

func setSpec(o map[string]any, kv ...any) map[string]any {
	c := deepCopyMap(o)
	sp := c["spec"].(map[string]any)
	for i := 0; i < len(kv); i += 2 {
		sp[kv[i].(string)] = kv[i+1]
	}
	return c
}

func stamped(o map[string]any, ann map[string]any) map[string]any { return withAnnotations(o, ann) }

func labelled(o map[string]any, k, v string) map[string]any {
	c := deepCopyMap(o)
	md := c["metadata"].(map[string]any)
	l, _ := md["labels"].(map[string]any)
	if l == nil {
		l = map[string]any{}
	}
	l[k] = v
	md["labels"] = l
	return c
}

const (
	pns   = "krateo-system"
	ada   = "ada"
	other = "mallory"
)

func TestGroupManagementPolicyRendered(t *testing.T) {
	_, val, docs := renderGM(t, gmValues)
	if len(val.Spec.Validations) == 0 {
		t.Fatal("no validations")
	}
	var role map[string]any
	for _, d := range docs {
		if d["kind"] == "ClusterRole" {
			role = d
		}
	}
	if role == nil {
		t.Fatal("the ClusterRole of the Kyverno admission controller is not rendered")
	}
	if l := role["metadata"].(map[string]any)["labels"].(map[string]any); l["rbac.kyverno.io/aggregate-to-admission-controller"] != "true" {
		t.Fatalf("labels: %v", l)
	}
	rules := role["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("rules: %v", rules)
	}
	r := rules[0].(map[string]any)
	if strings.Join(toStrings(r["verbs"]), ",") != "get,list" || strings.Join(toStrings(r["resources"]), ",") != "groupscopes" {
		t.Fatalf("the admission controller may read groupscopes (get, list) and nothing else: %v", r)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

type gmCase struct {
	name     string
	req      map[string]any
	obj, old map[string]any
	want     string // a code; "" = admitted
	scopes   scopeFixture
	noScope  bool
}

func (r *gmRig) run(t *testing.T, cases []gmCase) {
	t.Helper()
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			rg := *r
			rg.t = t
			rg.scopes = r.scopes
			if c.noScope {
				rg.scopes = nil
			}
			if c.scopes != nil {
				rg.scopes = c.scopes
			}
			got := rg.admit(c.req, c.obj, c.old)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("want it admitted, refused with %q", got)
				}
				return
			}
			if len(got) == 0 {
				t.Fatalf("want %s, it was admitted", c.want)
			}
			for _, m := range got {
				if strings.HasPrefix(m, c.want+": ") {
					return
				}
			}
			t.Fatalf("want a refusal with code %s, got %q", c.want, got)
		})
	}
}
