package chartpolicy

import (
	"strings"
	"testing"
)

// gm is a GroupMembership for the group, looked up (when it is a bare name) at baseURL.
func gm(group, baseURL string, labels map[string]any) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "m", "labels": labels},
		"spec":     map[string]any{"username": "ada", "group": group, "identityProvider": map[string]any{"realm": "r", "baseURL": baseURL}},
	}
}

// TestMembershipWriters is the rule of groupMemberships.writers, evaluated on the policy as the chart renders it.
func TestMembershipWriters(t *testing.T) {
	p := renderPolicy(t, "-membership-writers",
		"groupMemberships.writers.mode=refuse",
		"groupMemberships.writers.protected={/Admins,/org/leads,/É}",
		"groupMemberships.writers.allowed[0].name=tenants",
		"groupMemberships.writers.allowed[0].userPrefixes={system:serviceaccount:charts:tenants-v}",
		"groupMemberships.writers.allowed[0].membershipPrefixes={t:,/t:}",
		"groupMemberships.writers.allowed[1].name=realm",
		"groupMemberships.writers.allowed[1].userGroups={operators}",
		"groupMemberships.writers.allowed[1].memberships={/admins}",
		"groupMemberships.writers.allowed[1].membershipPrefixes={/}",
		"accessRequest.group=/people",
	)
	const (
		no    = "MembershipWriterNotAllowed"
		plain = "MembershipGroupNotPlain"
		a, b  = "http://idp.example.com", "http://other.example.com"
	)
	tenants := request("CREATE", "system:serviceaccount:charts:tenants-v1-2-3", "system:serviceaccounts")
	operator := request("CREATE", "olga", "operators")
	nobody := request("CREATE", "ada", "users")
	own := request("CREATE", controller)
	update := func(r map[string]any) map[string]any {
		return map[string]any{"operation": "UPDATE", "userInfo": r["userInfo"]}
	}

	for _, c := range []struct {
		name     string
		req      map[string]any
		obj, old map[string]any
		want     []string // the refusals, each by the word it begins with
	}{
		{"not a writer, an ordinary group", nobody, gm("/t:x", a, nil), nil, []string{no}},
		{"not a writer, a protected group", nobody, gm("/admins", a, nil), nil, []string{no}},
		{"the writer's prefix, a path", tenants, gm("/t:x:admin", a, nil), nil, nil},
		{"the writer's prefix, a bare name", tenants, gm("t:x:member", a, nil), nil, nil},
		{"a group outside the writer's list", tenants, gm("/people", a, nil), nil, []string{no}},
		{"another account of the same namespace", request("CREATE", "system:serviceaccount:charts:other-v1"), gm("/t:x", a, nil), nil, []string{no}},
		{"the same account name in another namespace", request("CREATE", "system:serviceaccount:x:tenants-v1"), gm("/t:x", a, nil), nil, []string{no}},
		{"a prefix covers a group that is not protected", operator, gm("/org/dev", a, nil), nil, nil},
		{"a protected group that is named exactly", operator, gm("/admins", a, nil), nil, nil},
		{"named exactly means as written", operator, gm("/Admins", a, nil), nil, []string{no}},
		{"a protected group that only a prefix covers", operator, gm("/org/leads", a, nil), nil, []string{no}},
		{"below a protected group", operator, gm("/admins/sub", a, nil), nil, []string{no}},
		{"a name that only begins like a protected group", operator, gm("/administration", a, nil), nil, nil},
		{"a protected group with a capital letter outside ASCII", operator, gm("/É", a, nil), nil, []string{no}},
		{"below it", operator, gm("/É/x", a, nil), nil, []string{no}},
		{"a bare name that is the last part of a protected path", request("CREATE", "x", "operators"), gm("leads", a, nil), nil, []string{no}},
		{"a dot part", tenants, gm("/t:x/../admins", a, nil), nil, []string{plain}},
		{"a single dot part", tenants, gm("/t:x/./y", a, nil), nil, []string{plain}},
		{"an empty part", tenants, gm("/t:x//admins", a, nil), nil, []string{plain}},
		{"a slash at the end", tenants, gm("/t:x/", a, nil), nil, []string{plain}},
		{"an encoded dot part", tenants, gm("/t:x/%2E%2e/admins", a, nil), nil, []string{plain}},
		{"an encoded slash", tenants, gm("/t:x%2Fadmins", a, nil), nil, []string{plain}},
		{"dots within a name", tenants, gm("/t:acc.one..two:member", a, nil), nil, nil},
		{"this release's controller, the group of approved requests", own, gm("/people", a, nil), nil, nil},
		{"this release's controller, another group", own, gm("/t:x", a, nil), nil, []string{no}},
		{"anybody labels an object that exists", update(nobody), gm("/admins", a, map[string]any{"x": "y"}), gm("/admins", a, nil), nil},
		{"an object that exists with a path that is not plain", update(nobody), gm("/a//b", a, map[string]any{"x": "y"}), gm("/a//b", a, nil), nil},
		{"another identityProvider", update(nobody), gm("t:x", b, nil), gm("t:x", a, nil), []string{no}},
		{"another identityProvider, by the writer", update(tenants), gm("t:x", b, nil), gm("t:x", a, nil), nil},
		{"the bare name becomes the path", update(nobody), gm("/t:x", a, nil), gm("t:x", a, nil), []string{no}},
		{"the bare name becomes the path, by the writer", update(tenants), gm("/t:x", a, nil), gm("t:x", a, nil), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := p.admit(t, c.req, c.obj, c.old)
			ok := len(got) == len(c.want)
			for i := 0; ok && i < len(got); i++ {
				ok = strings.HasPrefix(got[i], c.want[i]+":")
			}
			if !ok {
				t.Errorf("refused by %q, want %q", got, c.want)
			}
		})
	}
}
