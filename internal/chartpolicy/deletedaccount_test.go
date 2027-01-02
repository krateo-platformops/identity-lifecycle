package chartpolicy

import (
	"strings"
	"testing"
)

// TestDeletedAccountAdmission is the rule of spec.deletedAccountID, evaluated on the policy as the chart renders it: the names of the
// installation write it, and nobody else, the people service included.
func TestDeletedAccountAdmission(t *testing.T) {
	p := renderPolicy(t, "-account-deletion-request",
		"userLifecycle.accountDeletion.requestPolicy.enabled=true",
		"userLifecycle.accountDeletion.requestPolicy.users={operator}",
		"userLifecycle.accountDeletion.requestPolicy.groups={/platform/admins}",
	)
	ul := func(username, realm, id string) map[string]any {
		spec := map[string]any{"username": username, "state": "Deactivated", "identityProvider": map[string]any{"baseURL": "https://idp.example.com", "realm": realm}}
		if id != "" {
			spec["deletedAccountID"] = id
		}
		return map[string]any{"metadata": map[string]any{"name": "one"}, "spec": spec}
	}
	const service = "system:serviceaccount:krateo-system:identity-lifecycle-people"
	for _, c := range []struct {
		name     string
		req      map[string]any
		obj, old map[string]any
		admitted bool
	}{
		{"a listed user writes it", request("CREATE", "operator"), ul("ada", "r", "id-1"), nil, true},
		{"a member of a listed group writes it", request("UPDATE", "olga", "/platform/admins"), ul("ada", "r", "id-1"), ul("ada", "r", ""), true},
		{"somebody makes an object without it", request("CREATE", "mallory", "users"), ul("ada", "r", ""), nil, true},
		{"somebody changes another field of an object with it", request("UPDATE", "mallory"), ul("ada", "r", "id-1"), ul("ada", "r", "id-1"), true},
		{"somebody makes an object with it", request("CREATE", "mallory", "users"), ul("ada", "r", "id-1"), nil, false},
		{"somebody adds it", request("UPDATE", "mallory"), ul("ada", "r", "id-1"), ul("ada", "r", ""), false},
		{"somebody changes it", request("UPDATE", "mallory"), ul("ada", "r", "id-2"), ul("ada", "r", "id-1"), false},
		{"somebody points an object with it at another username", request("UPDATE", "mallory"), ul("bo", "r", "id-1"), ul("ada", "r", "id-1"), false},
		{"somebody points an object with it at another realm", request("UPDATE", "mallory"), ul("ada", "other", "id-1"), ul("ada", "r", "id-1"), false},
		{"the people service makes an object with it", request("CREATE", service), ul("ada", "r", "id-1"), nil, false},
	} {
		refused := p.admit(t, c.req, c.obj, c.old)
		if c.admitted != (len(refused) == 0) || (!c.admitted && !strings.Contains(refused[0], "spec.deletedAccountID")) {
			t.Errorf("%s: %v", c.name, refused)
		}
	}
}
