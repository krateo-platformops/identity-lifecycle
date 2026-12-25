package chartpolicy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The catalog is one ConfigMap, and a ConfigMap may not exceed 1 MiB. The render refuses a catalog over catalogLimit bytes with a
// message of its own; these tests render catalogs on each side of that limit.
const catalogLimit = 1000000

// catalogValues is the accessRequest.consent values for a catalog of full-size texts (4096 characters, the most the schema allows,
// 20 to a version) and one last text whose length is lastLen.
func catalogValues(fullTexts, lastLen int) string {
	text := func(n int) string { return strings.Repeat("a", n) }
	var b strings.Builder
	b.WriteString("accessRequest:\n  intake:\n    enabled: true\n    trustedProxies:\n      - 10.0.0.0/8\n  consent:\n    enabled: true\n    defaultLanguage: en\n    processing:\n      kind: notice\n      current: v00\n      versions:\n")
	langs := []string{"en", "it", "de", "fr", "es", "pt", "nl", "pl", "sv", "da", "fi", "cs", "el", "hu", "ro", "bg", "hr", "sk", "sl", "lt"}
	total := fullTexts + 1
	for v := 0; total > 0; v++ {
		b.WriteString("        - name: v" + string(rune('0'+v/10)) + string(rune('0'+v%10)) + "\n          texts:\n")
		for l := 0; l < 20 && total > 0; l++ {
			n := 4096
			if total == 1 {
				n = lastLen
			}
			b.WriteString("            - language: " + langs[l] + "\n              text: " + text(n) + "\n")
			total--
		}
	}
	return b.String()
}

// renderCatalog renders the consent ConfigMap for the values and returns the catalog's size in bytes, or the helm error.
func renderCatalog(t *testing.T, values string) (int, string) {
	t.Helper()
	args := chartArgs(t)
	f := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(f, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	args = append(args, "-f", f, "--show-only", "templates/consent.yaml")
	out, err := exec.Command("helm", args...).CombinedOutput()
	if err != nil {
		return 0, string(out)
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := yaml.Unmarshal(out, &cm); err != nil {
		t.Fatalf("%v\n%.300s", err, out)
	}
	cat := strings.TrimSuffix(cm.Data["catalog.json"], "\n") // the block scalar of the ConfigMap keeps one line break after the JSON
	if !json.Valid([]byte(cat)) {
		t.Fatalf("the catalog is not JSON: %.200s", cat)
	}
	return len(cat), ""
}

func TestCatalogSizeLimitIsEnforcedByTheRender(t *testing.T) {
	// 242 full texts: about 998000 bytes, then one text sized to land exactly on the limit and one byte over it.
	probe, msg := renderCatalog(t, catalogValues(242, 1))
	if msg != "" {
		t.Fatalf("a catalog under the limit was refused: %s", msg)
	}
	exact := 1 + catalogLimit - probe // the last text's length for a catalog of exactly catalogLimit bytes
	if exact < 1 || exact > 4096 {
		t.Fatalf("the probe does not allow a last text of a valid length: size %d", probe)
	}
	if n, msg := renderCatalog(t, catalogValues(242, exact)); msg != "" || n != catalogLimit {
		t.Fatalf("a catalog of exactly %d bytes: size %d, refused: %s", catalogLimit, n, msg)
	}
	_, msg = renderCatalog(t, catalogValues(242, exact+1))
	if !strings.Contains(msg, "over the 1000000 bytes that one ConfigMap can hold") || !strings.Contains(msg, "1000001 bytes as rendered") {
		t.Fatalf("a catalog one byte over the limit was not refused with the size message: %s", msg)
	}
}
