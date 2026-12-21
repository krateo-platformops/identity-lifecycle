package chartpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The same case table, run through the real Kyverno engine: the Kyverno CLI (kyverno apply), pinned by version and
// checksum in CI (hack/kyverno-cli.sh). Set KYVERNO_CLI to the binary; the test is skipped without it.
//
// What the CLI cannot express, and stays with the cel-go table above and the cluster e2e:
//   - an UPDATE whose object differs from the old one (the CLI applies the same resource as both): immutable
//     fields, stamp changes, state changes, mirrors that lose their label;
//   - the mutation's output on a real object (it needs the API server's type converter) - checked separately below
//     on the stamps' expressions only;
//   - resource.List (GroupScope): the CLI has no REST mapper for the kind, so the variable is replaced by the
//     platform's GroupScope literal; the lookup expression itself is compiled by the engine unchanged in the
//     other test, and its answer is covered by the e2e on a real cluster.
//   - a request uid, and a trusted writer (matchConditions evaluate, so these are covered: the case is skipped).

var codeLine = regexp.MustCompile(`(?m)^\d+ - +([a-z_]+): `)

func kyvernoCLI(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("KYVERNO_CLI")
	if bin == "" {
		t.Skip("KYVERNO_CLI is not set: the cases are run through the real Kyverno engine in CI")
	}
	return bin
}

func renderForCLI(t *testing.T) string {
	t.Helper()
	_, _, _ = renderGM(t, gmValues) // fail early with the helm error
	dir := t.TempDir()
	script, _ := filepath.Abs("../../hack/kyverno-render.sh")
	if out, err := exec.Command(script, dir).CombinedOutput(); err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	// The GroupScope lookup is replaced by the platform's own literal (see above).
	var p map[string]any
	b, _ := os.ReadFile(filepath.Join(dir, "ValidatingPolicy.yaml"))
	if err := yaml.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	vars := p["spec"].(map[string]any)["variables"].([]any)
	replaced := false
	for _, v := range vars {
		m := v.(map[string]any)
		if m["name"] == "scopes" {
			m["expression"] = "[dyn({'metadata': dyn({'name': 'default'}), 'status': dyn({'topLevel': dyn(true), 'parents': dyn([]), 'identityProviders': dyn([dyn({'name': 'upstream-oidc'}), dyn({'name': 'upstream-saml'})])})})]"
			replaced = true
		}
	}
	if !replaced {
		t.Fatal("the scopes variable is not in the policy")
	}
	out, _ := yaml.Marshal(p)
	f := filepath.Join(dir, "ValidatingPolicy-static.yaml")
	if err := os.WriteFile(f, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGroupManagementKyvernoEngine(t *testing.T) {
	bin := kyvernoCLI(t)
	pol := renderForCLI(t)
	for _, c := range gmAllCases() {
		c := c
		op, _ := c.req["operation"].(string)
		if c.scopes != nil || c.noScope || c.req["subResource"] != nil {
			continue
		}
		if op == "UPDATE" && !reflect.DeepEqual(c.obj, c.old) {
			continue
		}
		if op == "UPDATE" && c.old == nil {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			// Not t.TempDir(): its name carries the case name, and the CLI splits a path list on commas.
			dir, err := os.MkdirTemp("", "kyverno-case")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			target := c.obj
			if op == "DELETE" {
				target = c.old
			}
			if op == "CREATE" {
				// What the mutation would have stamped (the mutation is tested apart).
				target = withAnnotations(target, map[string]any{"identity.krateo.io/created-by": c.req["userInfo"].(map[string]any)["username"]})
			}
			write := func(name string, v any) string {
				b, err := yaml.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				f := filepath.Join(dir, name)
				if err := os.WriteFile(f, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return f
			}
			res := write("res.yaml", target)
			ui := write("ui.yaml", map[string]any{"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "UserInfo", "metadata": map[string]any{"name": "u"}, "userInfo": c.req["userInfo"]})
			args := []string{"apply", pol, "-r", res, "-u", ui}
			if op != "" && op != "CREATE" {
				vals := write("values.yaml", map[string]any{"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Values", "globalValues": map[string]any{"request.operation": op}})
				args = append(args, "-f", vals)
			}
			out, err := exec.Command(bin, args...).CombinedOutput()
			text := string(out)
			if err != nil && !strings.Contains(text, "fail:") {
				t.Fatalf("kyverno: %v\n%s", err, text)
			}
			var codes []string
			for _, m := range codeLine.FindAllStringSubmatch(text, -1) {
				codes = append(codes, m[1])
			}
			if c.want == "" {
				if len(codes) != 0 {
					t.Fatalf("want it admitted, the engine refused with %v\n%s", codes, text)
				}
				return
			}
			for _, code := range codes {
				if code == c.want {
					return
				}
			}
			t.Fatalf("want %s, the engine said %v\n%s", c.want, codes, text)
		})
	}
}

// The mutating policy compiles in the real engine, with time.now() and the annotations' expression.
func TestGroupManagementKyvernoMutationCompiles(t *testing.T) {
	bin := kyvernoCLI(t)
	_, _, _ = renderGM(t, gmValues)
	dir := t.TempDir()
	script, _ := filepath.Abs("../../hack/kyverno-render.sh")
	if out, err := exec.Command(script, dir).CombinedOutput(); err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	res := filepath.Join(dir, "res.yaml")
	if err := os.WriteFile(res, []byte("apiVersion: identity.krateo.io/v1alpha1\nkind: UserGroup\nmetadata: {name: g, namespace: krateo-system}\nspec: {parent: /x, name: y, state: Present}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui := filepath.Join(dir, "ui.yaml")
	if err := os.WriteFile(ui, []byte("apiVersion: cli.kyverno.io/v1alpha1\nkind: UserInfo\nmetadata: {name: u}\nuserInfo: {username: ada, groups: [x]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command(bin, "apply", filepath.Join(dir, "MutatingPolicy.yaml"), "-r", res, "-u", ui).CombinedOutput()
	text := string(out)
	if strings.Contains(text, "failed to compile") || strings.Contains(text, "undefined") {
		t.Fatalf("the engine does not compile the mutation:\n%s", text)
	}
	if !strings.Contains(text, "policy identity-lifecycle-group-management-stamp applied to") {
		t.Fatalf("the engine did not apply the mutation:\n%s", text)
	}
}
