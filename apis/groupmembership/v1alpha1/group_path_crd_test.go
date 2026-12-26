package v1alpha1_test

import (
	"strings"
	"testing"

	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// spec.group is immutable, with one exception: a bare name can be changed to the path in the membership's own status.groupPath. The rule is on the
// whole object (only there is the old status visible); the apiserver's own CEL validator runs it, no cluster is involved.

const groupRefused = "group is immutable"

// legacy is a membership whose group is given by a bare name, with the connection fields the CRD asks for then; groupPath is the status's path
// ("" for none).
func legacy(group, groupPath string, withConnection bool) map[string]any {
	idp := map[string]any{"type": "keycloak", "realm": "example"}
	if withConnection {
		idp["baseURL"] = "https://sso.example.invalid"
		idp["clientID"] = "client"
		idp["clientSecretRef"] = map[string]any{"name": "s", "namespace": "ns", "key": "k"}
	}
	m := membership(map[string]any{"group": group, "username": "ada", "identityProvider": idp}, "")
	if groupPath != "" {
		m["status"] = map[string]any{"phase": "Member", "groupPath": groupPath}
	}
	return m
}

func TestABareGroupNameChangesToTheOnePathOfItsStatus(t *testing.T) {
	old := legacy("dev", "/org/dev", true)
	// with the three connection fields removed in the same update, and with them left in place
	for name, withConnection := range map[string]bool{"fields removed": false, "fields kept": true} {
		if got := run(t, legacy("/org/dev", "/org/dev", withConnection), old); got != "" {
			t.Errorf("%s: the change to the path of status.groupPath was refused: %s", name, got)
		}
	}
	// a subgroup path as well
	if got := run(t, legacy("/org/team/dev", "/org/team/dev", false), legacy("dev", "/org/team/dev", true)); got != "" {
		t.Errorf("a path of two levels was refused: %s", got)
	}
}

// The way back: a path changes to its last part, when the status holds exactly that path. The three connection fields must be there again in the
// same update (the rule of a bare name, which is not new).
func TestAPathChangesBackToItsLastPartWithTheConnectionFields(t *testing.T) {
	old := legacy("/org/team/dev", "/org/team/dev", false)
	if got := run(t, legacy("dev", "/org/team/dev", true), old); got != "" {
		t.Fatalf("the way back to the last part was refused: %s", got)
	}
	if got := run(t, legacy("dev", "/org/dev", true), legacy("/org/dev", "/org/dev", false)); got != "" {
		t.Fatalf("a top-level group's way back was refused: %s", got)
	}
	// without the fields the spec's own rule refuses it, as for any bare name
	if got := run(t, legacy("dev", "/org/team/dev", false), old); !strings.Contains(got, "a group given by bare name needs identityProvider") {
		t.Fatalf("the way back without the connection fields: %q", got)
	}
}

// Forward and back in a row, each step judged against the one before (the status is the same all the time).
func TestTheFormCanChangeBackAndForthInARow(t *testing.T) {
	steps := []map[string]any{
		legacy("dev", "/org/team/dev", true), legacy("/org/team/dev", "/org/team/dev", false),
		legacy("dev", "/org/team/dev", true), legacy("/org/team/dev", "/org/team/dev", false),
	}
	for i := 1; i < len(steps); i++ {
		if got := run(t, steps[i], steps[i-1]); got != "" {
			t.Errorf("step %d was refused: %s", i, got)
		}
	}
	// never a jump to something else in between
	if got := run(t, legacy("/org/dev", "/org/team/dev", false), steps[2]); !strings.Contains(got, groupRefused) {
		t.Errorf("a bare name to another path: %q", got)
	}
}

// A membership that is being deleted: its finalizer is released by an update that does not touch spec.group, and the rule never stands in the way.
func TestAnUpdateThatKeepsTheGroupIsNeverBlockedWhileTheObjectIsDeleted(t *testing.T) {
	for _, m := range []map[string]any{legacy("dev", "/org/dev", true), legacy("/org/dev", "/org/dev", false), legacy("dev", "", true)} {
		m["metadata"].(map[string]any)["deletionTimestamp"] = "2026-12-25T00:00:00Z"
		m["metadata"].(map[string]any)["finalizers"] = []any{"example.invalid/hold"}
		next := legacy(m["spec"].(map[string]any)["group"].(string), "", false)
		next["spec"] = m["spec"]
		next["status"] = m["status"]
		next["metadata"] = map[string]any{"name": "m", "namespace": "ns", "deletionTimestamp": "2026-12-25T00:00:00Z"} // the finalizer is gone
		if got := run(t, next, m); got != "" {
			t.Errorf("the update that releases the finalizer was refused: %s", got)
		}
	}
}

func TestEveryOtherChangeOfTheGroupStaysRefused(t *testing.T) {
	for _, c := range []struct {
		name        string
		old, update map[string]any
	}{
		{"a bare name to another path than the one in the status", legacy("dev", "/org/dev", true), legacy("/other/dev", "/org/dev", false)},
		{"a bare name to a path with the same last part but another parent", legacy("dev", "/org/team/dev", true), legacy("/org/dev", "/org/team/dev", false)},
		{"a path to a name that is not its last part", legacy("/org/dev", "/org/dev", false), legacy("ops", "/org/dev", true)},
		{"a path to a name that is the end of its last part", legacy("/org/dev", "/org/dev", false), legacy("ev", "/org/dev", true)},
		{"a path to a name that holds a slash", legacy("/org/team/dev", "/org/team/dev", false), legacy("team/dev", "/org/team/dev", true)},
		{"a path to its last part while status.groupPath is another path", legacy("/org/dev", "/other/dev", false), legacy("dev", "/other/dev", true)},
		{"a path to its last part while status.groupPath is empty", legacy("/org/dev", "", false), legacy("dev", "", true)},
		{"a path to its last part while the status names the last part", legacy("/org/dev", "dev", false), legacy("dev", "dev", true)},
		{"a path to another path", legacy("/org/dev", "/org/dev", false), legacy("/org/ops", "/org/dev", false)},
		{"a path to another path that the status names", legacy("/org/dev", "/org/ops", false), legacy("/org/ops", "/org/ops", false)},
		{"a bare name to another bare name", legacy("dev", "/org/dev", true), legacy("ops", "/org/dev", true)},
		{"a bare name to the path while status.groupPath is empty", legacy("dev", "", true), legacy("/org/dev", "", false)},
		{"a bare name to the path while the status has no groupPath", legacy("dev", "", true), legacy("/org/dev", "/org/dev", false)},
		{"a bare name to the bare name of the status", legacy("dev", "dev", true), legacy("ops", "dev", true)},
	} {
		got := run(t, c.update, c.old)
		if !strings.Contains(got, groupRefused) {
			t.Errorf("%s: want the refusal, got %q", c.name, got)
		}
	}
	// an empty status (no status at all) on the old object
	noStatus := legacy("dev", "", true)
	delete(noStatus, "status")
	if got := run(t, legacy("/org/dev", "/org/dev", false), noStatus); !strings.Contains(got, groupRefused) {
		t.Errorf("an old object without a status: want the refusal, got %q", got)
	}
}

// What did not change is not refused, and the exception does not open the other rules: a path stays a path, an object whose group is the same is fine.
func TestAnUnchangedGroupIsFine(t *testing.T) {
	for _, m := range []map[string]any{legacy("dev", "/org/dev", true), legacy("/org/dev", "/org/dev", false)} {
		if got := run(t, m, m); got != "" {
			t.Errorf("an unchanged membership was refused: %s", got)
		}
	}
}

// A bare name still needs the connection fields: only the change to the path lets them go.
func TestABareNameKeepsNeedingTheConnectionFields(t *testing.T) {
	if got := run(t, legacy("dev", "/org/dev", false), nil); !strings.Contains(got, "a group given by bare name needs identityProvider") {
		t.Fatalf("a bare name without the fields on creation: %q", got)
	}
}

func TestTheGroupAndItsPathAreBounded(t *testing.T) {
	crd, _ := loadCRD(t)
	sv, _, err := apiservervalidation.NewSchemaValidator(crd.Spec.Validation.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	path := "/" + strings.Repeat("a", 1023) // 1024 characters
	check := func(group, groupPath string) int {
		m := legacy(group, groupPath, false)
		return len(apiservervalidation.ValidateCustomResource(field.NewPath(""), m, sv))
	}
	if n := check(path, path); n != 0 {
		t.Errorf("1024 characters were refused (%d errors)", n)
	}
	if n := check(path+"a", "/org/dev"); n == 0 {
		t.Error("a group of 1025 characters was accepted")
	}
	if n := check("/org/dev", path+"a"); n == 0 {
		t.Error("a status.groupPath of 1025 characters was accepted")
	}
}
