package chartpolicy

import (
	"maps"
	"strings"
	"testing"
)

const (
	invitedBy  = "access.krateo.io/invited-by"
	resend     = "access.krateo.io/resend"
	confirmed  = "access.krateo.io/resend-confirmed"
	controller = "system:serviceaccount:krateo-system:identity-lifecycle-controller"
)

// inv is an invitation by alice as the mutation leaves it; the options change it.
func inv(opts ...func(meta, spec map[string]any)) map[string]any {
	meta := map[string]any{"name": "ada", "annotations": map[string]any{invitedBy: "alice"}}
	spec := map[string]any{"username": "ada", "email": "ada@example.com"}
	for _, o := range opts {
		o(meta, spec)
	}
	return map[string]any{"metadata": meta, "spec": spec}
}

func groups(g ...any) func(_, _ map[string]any) {
	return func(_, spec map[string]any) { spec["groups"] = g }
}

func ann(k, v string) func(_, _ map[string]any) {
	return func(meta, _ map[string]any) {
		a := maps.Clone(meta["annotations"].(map[string]any))
		if a[k] = v; v == "" {
			delete(a, k)
		}
		meta["annotations"] = a
	}
}

func meta(k string, v any) func(_, _ map[string]any) {
	return func(m, _ map[string]any) { m[k] = v }
}

func finalizers(f ...any) func(_, _ map[string]any) { return meta("finalizers", f) }

// TestAccountInvitationAdmission is the rule set of the invitation policy, evaluated on the policy
// as the chart renders it. Every refusal is by the rule it is meant to test and by no other.
func TestAccountInvitationAdmission(t *testing.T) {
	p := renderPolicy(t, "-account-invitation",
		"accountInvitation.enabled=true",
		"accountInvitation.allowedGroups={/team-a,/org/dev,/platform}",
		"accountInvitation.protectedGroups={/team-a/leads,ops,eu/root}",
		"accessRequest.deciders.groups={admins}",
		"accessRequest.deciders.users={carol}",
	)
	const (
		who       = "never a ServiceAccount"
		stamped   = "carries the stamp"
		clean     = "without finalizers"
		allowed   = "must be one of accountInvitation.allowedGroups"
		protected = "is protected"
		fixed     = "invited-by never changes"
		resendMsg = "resend is set by"
		finMsg    = "changes the finalizers"
		onlyMsg   = "the only thing that may be changed"
		own       = "identity.krateo.io/finalizer"
	)
	create := request("CREATE", "alice", "admins")
	update := request("UPDATE", "alice", "admins")
	other := request("UPDATE", "mallory", "users")
	ctrl := request("UPDATE", controller)
	gc := request("UPDATE", "system:serviceaccount:kube-system:generic-garbage-collector")

	for _, c := range []struct {
		name        string
		req         map[string]any
		object, old map[string]any
		want        []string // one substring per expected refusal; empty: admitted
	}{
		{"an administrator invites without groups", create, inv(), nil, nil},
		{"an administrator named as a user invites", request("CREATE", "carol"), inv(ann(invitedBy, "carol")), nil, nil},
		{"an allowed group", create, inv(groups("/team-a")), nil, nil},
		{"a group below an allowed one", create, inv(groups("/team-a/backend", "/org/dev/x/y")), nil, nil},

		{"somebody else invites", request("CREATE", "mallory", "users"), inv(ann(invitedBy, "mallory")), nil, []string{who}},
		{"a person without any group invites", map[string]any{"operation": "CREATE", "userInfo": map[string]any{"username": "mallory"}}, inv(ann(invitedBy, "mallory")), nil, []string{who}},
		{"a ServiceAccount in the administrators' group invites", request("CREATE", "system:serviceaccount:ns:sa", "admins"), inv(ann(invitedBy, "system:serviceaccount:ns:sa")), nil, []string{who}},
		{"the controller invites", request("CREATE", controller), inv(ann(invitedBy, controller)), nil, []string{who}},
		{"a forged stamp", create, inv(ann(invitedBy, "bob")), nil, []string{stamped}},
		{"no stamp at all", create, inv(func(m, _ map[string]any) { delete(m, "annotations") }), nil, []string{stamped}},
		{"created with a finalizer", create, inv(finalizers("example.com/x")), nil, []string{clean}},
		{"created with an owner", create, inv(meta("ownerReferences", []any{map[string]any{"name": "x"}})), nil, []string{clean}},
		{"created with a resend", create, inv(ann(resend, "1")), nil, []string{clean}},

		{"a group outside the list", create, inv(groups("/team-b")), nil, []string{allowed}},
		{"one allowed and one not", create, inv(groups("/team-a", "/team-b")), nil, []string{allowed}},
		{"a group that only begins like an allowed one", create, inv(groups("/team-ab")), nil, []string{allowed}},
		{"the parent of an allowed group", create, inv(groups("/org")), nil, []string{allowed}},
		{"an allowed group in another case", create, inv(groups("/Team-A")), nil, []string{allowed}},

		{"a protected path below an allowed group", create, inv(groups("/team-a/leads")), nil, []string{protected}},
		{"below a protected path", create, inv(groups("/team-a/leads/x")), nil, []string{protected}},
		{"a protected path in another case", create, inv(groups("/team-a/LEADS")), nil, []string{protected}},
		{"a group that only begins like a protected one", create, inv(groups("/team-a/leadsmen")), nil, nil},
		{"the administrators' group below an allowed one", create, inv(groups("/platform/admins")), nil, []string{protected}},
		{"below the administrators' group", create, inv(groups("/platform/admins/x")), nil, []string{protected}},
		{"the administrators' group at the top", create, inv(groups("/admins")), nil, []string{allowed, protected}},
		{"a bare protected name as a segment", create, inv(groups("/platform/eu/ops")), nil, []string{protected}},
		{"a segment that only begins like a protected name", create, inv(groups("/platform/opsview")), nil, nil},

		{"two groups, one of them protected", create, inv(groups("/team-a", "/team-a/leads")), nil, []string{protected}},
		{"a protected name of two segments", create, inv(groups("/platform/eu/root/x")), nil, []string{protected}},
		{"half of a protected name of two segments", create, inv(groups("/platform/eu", "/platform/root")), nil, nil},

		// "~/" is a slash inside a name, or the end of a name that ends in "~": both readings are checked.
		{"an escaped slash does not make a group part of an allowed one", create, inv(groups("/team-a~/x")), nil, []string{allowed}},
		{"an escaped slash below an allowed group", create, inv(groups("/team-a/x~/y")), nil, nil},
		{"a protected name after an escaped slash", create, inv(groups("/platform/x~/admins")), nil, []string{protected}},
		{"a protected name before an escaped slash", create, inv(groups("/platform/admins~/x")), nil, []string{protected}},
		{"a protected path with an escaped slash", create, inv(groups("/team-a~/leads")), nil, []string{allowed, protected}},
		{"below a protected path, escaped", create, inv(groups("/team-a/leads~/x")), nil, []string{protected}},

		{"an update that changes nothing", other, inv(), inv(), nil},
		{"an administrator asks for the mail again", update, inv(ann(resend, "2")), inv(ann(resend, "1")), nil},
		{"an administrator removes the resend", update, inv(), inv(ann(resend, "1")), nil},
		{"somebody else asks for the mail again", other, inv(ann(resend, "2")), inv(), []string{resendMsg}},
		{"a ServiceAccount asks for the mail again", request("UPDATE", "system:serviceaccount:ns:sa", "admins"), inv(ann(resend, "2")), inv(), []string{resendMsg}},
		{"an administrator confirms", update, inv(ann(resend, "2"), ann(confirmed, "2")), inv(ann(resend, "1")), nil},
		{"somebody else confirms", other, inv(ann(confirmed, "2")), inv(), []string{"resend-confirmed is set by"}},
		{"a ServiceAccount confirms", request("UPDATE", "system:serviceaccount:ns:sa", "admins"), inv(ann(confirmed, "2")), inv(), []string{"resend-confirmed is set by"}},
		{"somebody else sets both at once", other, inv(ann(resend, "2"), ann(confirmed, "2")), inv(), []string{resendMsg, "resend-confirmed is set by"}},
		{"an update that changes nothing", update, inv(ann(resend, "1"), ann(confirmed, "1")), inv(ann(resend, "1"), ann(confirmed, "1")), nil},
		{"the controller adds its finalizer to a confirmed invitation", ctrl, inv(ann(confirmed, "1"), finalizers(own)), inv(ann(confirmed, "1")), nil},
		{"a confirmation of 65 characters", update, inv(ann(confirmed, strings.Repeat("x", 65))), inv(), []string{"resend-confirmed is set by"}},
		{"created with a confirmation", create, inv(ann(confirmed, "1")), nil, []string{clean}},
		{"a resend value of 65 characters", update, inv(ann(resend, strings.Repeat("x", 65))), inv(), []string{resendMsg}},
		{"an administrator changes the stamp", update, inv(ann(invitedBy, "bob")), inv(), []string{fixed, onlyMsg}},
		{"an administrator removes the stamp", update, inv(ann(invitedBy, "")), inv(), []string{fixed, onlyMsg}},
		{"the controller changes the stamp", ctrl, inv(ann(invitedBy, "bob")), inv(), []string{fixed}},
		{"a stamp added later to an invitation without one", update, inv(), inv(ann(invitedBy, "")), []string{fixed, onlyMsg}},

		{"an administrator removes the controller's finalizer", update, inv(), inv(finalizers(own)), []string{finMsg}},
		{"an administrator empties the finalizers", update, inv(finalizers()), inv(finalizers(own)), []string{finMsg}},
		{"an administrator swaps the finalizer", update, inv(finalizers("x")), inv(finalizers(own)), []string{finMsg}},
		{"an administrator adds a finalizer", update, inv(finalizers(own, "x")), inv(finalizers(own)), []string{finMsg}},
		{"the controller adds its finalizer", ctrl, inv(finalizers(own)), inv(), nil},
		{"the controller removes its finalizer", ctrl, inv(), inv(finalizers(own)), nil},
		{"the garbage collector ends a foreground deletion", gc, inv(finalizers(own)), inv(finalizers(own, "foregroundDeletion")), nil},
		{"the garbage collector removes the controller's finalizer", gc, inv(), inv(finalizers(own)), []string{finMsg}},

		{"an administrator adds a label", update, inv(meta("labels", map[string]any{"a": "b"})), inv(), []string{onlyMsg}},
		{"an administrator adds an annotation", update, inv(ann("a", "b")), inv(), []string{onlyMsg}},
		{"an administrator adds an owner", update, inv(meta("ownerReferences", []any{map[string]any{"name": "x"}})), inv(), []string{onlyMsg}},
		{"the controller adds a label and an annotation", ctrl, inv(meta("labels", map[string]any{"a": "b"}), ann("a", "b")), inv(), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := p.admit(t, c.req, c.object, c.old)
			if len(got) != len(c.want) {
				t.Fatalf("want %d refusals %q, got %q", len(c.want), c.want, got)
			}
			for _, w := range c.want {
				if !strings.Contains(strings.Join(got, "\n"), w) {
					t.Fatalf("want a refusal mentioning %q, got %q", w, got)
				}
			}
		})
	}
}

// Without allowed groups nobody is invited into any group; without groups an invitation passes.
func TestAccountInvitationNoAllowedGroups(t *testing.T) {
	p := renderPolicy(t, "-account-invitation", "accountInvitation.enabled=true", "accessRequest.deciders.groups={admins}")
	create := request("CREATE", "alice", "admins")
	if got := p.admit(t, create, inv(), nil); len(got) != 0 {
		t.Fatalf("an invitation without groups is refused: %q", got)
	}
	if got := p.admit(t, create, inv(groups("/team-a")), nil); len(got) != 1 {
		t.Fatalf("a group with an empty list: want one refusal, got %q", got)
	}
}
