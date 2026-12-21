package chartpolicy

import (
	"strings"
	"testing"
)

func adm() map[string]any { return nil }

func gmAllCases() []gmCase {
	var all []gmCase
	for _, f := range []func() []gmCase{gmUserGroupCases, gmRuleCases, gmMembershipCases, gmScopeCases} {
		all = append(all, f()...)
	}
	return all
}

func TestGroupManagementCases(t *testing.T) {
	newRig(t).run(t, gmAllCases())
}

// The case table of the group-management policies: who, where, what, and the code that refuses it ("" = admitted).
// The numbers are the rows of the reviewed table.
func gmUserGroupCases() []gmCase {
	create := func(user string, ns string, groups ...string) map[string]any {
		return gmReq("CREATE", "usergroups", "UserGroup", ns, user, groups...)
	}
	update := func(user string, groups ...string) map[string]any {
		return gmReq("UPDATE", "usergroups", "UserGroup", pns, user, groups...)
	}
	base := userGroup(pns, "/tenants", "acme")
	absent := setSpec(base, "state", "Absent")
	mirrorOf := func(parent, name string) map[string]any {
		return labelled(userGroup(pns, parent, name), "identity.krateo.io/origin", "installation")
	}
	return []gmCase{
		{name: "1 an administrator creates a group", req: create(ada, pns), obj: base},
		{name: "1b a member of the administrators' group creates a group", req: create("bea", pns, "/admins"), obj: base},
		{name: "2 a top-level group", req: create(ada, pns), obj: userGroup(pns, "", "ops-team")},
		{name: "3 name Acme", req: create(ada, pns), obj: userGroup(pns, "/tenants", "Acme"), want: "invalid_name"},
		{name: "3 name a_b", req: create(ada, pns), obj: userGroup(pns, "/tenants", "a_b"), want: "invalid_name"},
		{name: "3 name -a", req: create(ada, pns), obj: userGroup(pns, "/tenants", "-a"), want: "invalid_name"},
		{name: "3 name a-", req: create(ada, pns), obj: userGroup(pns, "/tenants", "a-"), want: "invalid_name"},
		{name: "3 name of 64 characters", req: create(ada, pns), obj: userGroup(pns, "/tenants", strings.Repeat("a", 64)), want: "invalid_name"},
		{name: "3 name of 63 characters", req: create(ada, pns), obj: userGroup(pns, "/tenants", strings.Repeat("a", 63))},
		{name: "3 name a.b", req: create(ada, pns), obj: userGroup(pns, "/tenants", "a.b"), want: "invalid_name"},
		{name: "4 at a privileged path", req: create(ada, pns), obj: userGroup(pns, "", "admins"), want: "privileged_group"},
		{name: "4 at the other privileged path", req: create(ada, pns), obj: userGroup(pns, "", "tenants"), want: "privileged_group"},
		{name: "5 at a platform path", req: create(ada, pns), obj: userGroup(pns, "", "ops"), want: "platform_group"},
		{name: "5 at a direct child of a wildcard platform path", req: create(ada, pns), obj: userGroup(pns, "/areas", "x"), want: "platform_group"},
		{name: "5 at a grandchild of a wildcard platform path", req: create(ada, pns), obj: userGroup(pns, "/areas/x", "y")},
		{name: "5 the wildcard parent itself is not listed", req: create(ada, pns), obj: userGroup(pns, "", "areas")},
		{name: "5 a path that only shares a prefix with the wildcard parent", req: create(ada, pns), obj: userGroup(pns, "/areasx", "y")},
		{name: "6 under a privileged group", req: create(ada, pns), obj: userGroup(pns, "/admins", "sub")},
		{name: "7 a parent the GroupScope does not allow", req: create(ada, pns), obj: userGroup(pns, "/other", "x"), want: "parent_not_allowed",
			scopes: scopeFixture{{"metadata": map[string]any{"name": "default"}, "status": map[string]any{"topLevel": false, "parents": []any{"/tenants/a"}, "identityProviders": []any{}}}}},
		{name: "7 a parent below the one the GroupScope allows", req: create(ada, pns), obj: userGroup(pns, "/tenants/a/b", "x"),
			scopes: scopeFixture{{"metadata": map[string]any{"name": "default"}, "status": map[string]any{"topLevel": false, "parents": []any{"/tenants/a"}, "identityProviders": []any{}}}}},
		{name: "7 a parent that only shares a prefix of the allowed one, segment by segment", req: create(ada, pns), obj: userGroup(pns, "/tenants/ab", "x"), want: "parent_not_allowed",
			scopes: scopeFixture{{"metadata": map[string]any{"name": "default"}, "status": map[string]any{"topLevel": false, "parents": []any{"/tenants/a"}, "identityProviders": []any{}}}}},
		{name: "7 top level where the scope has no top level", req: create(ada, pns), obj: userGroup(pns, "", "x"), want: "parent_not_allowed",
			scopes: scopeFixture{{"metadata": map[string]any{"name": "default"}, "status": map[string]any{"topLevel": false, "parents": []any{"/tenants/a"}, "identityProviders": []any{}}}}},
		{name: "7 no GroupScope at all: refused", req: create(ada, pns), obj: base, noScope: true, want: "parent_not_allowed"},
		{name: "8 a forged created-by is overwritten by the mutation", req: create(ada, pns), obj: stamped(base, map[string]any{"identity.krateo.io/created-by": "someone-else"})},
		{name: "8 a state stamp on create", req: create(ada, pns), obj: stamped(base, map[string]any{"identity.krateo.io/state-by": "ada"}), want: "field_cannot_change"},
		{name: "9 created with state Absent", req: create(ada, pns), obj: absent, want: "field_cannot_change"},
		{name: "10 created with the origin label", req: create(ada, pns), obj: labelled(base, "identity.krateo.io/origin", "installation"), want: "field_cannot_change"},
		{name: "11 an administrator in another namespace", req: create(ada, "tenant-a"), obj: userGroup("tenant-a", "/tenants", "acme"), want: "outside_your_tenant"},
		{name: "12 a person who is not an administrator", req: create(other, pns), obj: base, want: "outside_your_tenant"},
		{name: "13 a tenant's own ServiceAccount", req: create("system:serviceaccount:tenant-a:builder", "tenant-a"), obj: userGroup("tenant-a", "/tenants", "acme"), want: "outside_your_tenant"},
		{name: "13b a ServiceAccount is never an administrator, even when named in the users", req: create("system:serviceaccount:tenant-a:ada", pns), obj: base, want: "outside_your_tenant"},
		{name: "14 the controller makes a mirror", req: create("system:serviceaccount:krateo-system:identity-lifecycle-controller", pns), obj: mirrorOf("", "legacy")},
		{name: "14 the controller updates a mirror", req: update("system:serviceaccount:krateo-system:identity-lifecycle-controller"), obj: mirrorOf("", "legacy"), old: mirrorOf("", "legacy")},
		{name: "15 an administrator edits the description", req: update(ada), obj: setSpec(base, "description", "new"), old: base},
		{name: "16 an administrator requests the removal", req: update(ada), obj: absent, old: base},
		{name: "18 a stamp changed without a change of state", req: update(ada), obj: stamped(setSpec(base, "description", "x"), map[string]any{"identity.krateo.io/state-by": "mallory"}), old: base, want: "field_cannot_change"},
		{name: "19 a stamp removed without a change of state", req: update(ada), obj: setSpec(base, "description", "x"),
			old: stamped(base, map[string]any{"identity.krateo.io/created-by": ada, "identity.krateo.io/state-by": ada, "identity.krateo.io/state-value": "Absent", "identity.krateo.io/state-at": "t"}), want: "field_cannot_change"},
		{name: "19b created-by removed", req: update(ada), obj: setSpec(base, "description", "x"), old: stamped(base, map[string]any{"identity.krateo.io/created-by": ada}), want: "field_cannot_change"},
		{name: "20 the parent changes", req: update(ada), obj: setSpec(base, "parent", "/tenants/b"), old: base, want: "field_cannot_change"},
		{name: "20 the name changes", req: update(ada), obj: setSpec(base, "name", "other"), old: base, want: "field_cannot_change"},
		{name: "21 removal of a platform path", req: update(ada), obj: setSpec(userGroup(pns, "", "ops"), "state", "Absent"), old: userGroup(pns, "", "ops"), want: "platform_group"},
		{name: "22 removal of a privileged path", req: update(ada), obj: setSpec(userGroup(pns, "", "admins"), "state", "Absent"), old: userGroup(pns, "", "admins"), want: "privileged_group"},
		{name: "23 an update of a mirror of an unlisted group", req: update(ada), obj: setSpec(mirrorOf("", "legacy"), "description", "x"), old: mirrorOf("", "legacy"), want: "platform_group"},
		{name: "24 an update of a mirror of a privileged group", req: update(ada), obj: setSpec(mirrorOf("", "admins"), "description", "x"), old: mirrorOf("", "admins"), want: "privileged_group"},
		{name: "25 the origin label removed from a mirror", req: update(ada), obj: userGroup(pns, "", "legacy"), old: mirrorOf("", "legacy"), want: "field_cannot_change"},
		{name: "25 the origin label added to a group", req: update(ada), obj: labelled(base, "identity.krateo.io/origin", "installation"), old: base, want: "field_cannot_change"},
		{name: "25b a finalizer added by a person", req: update(ada), obj: func() map[string]any {
			o := deepCopyMap(base)
			o["metadata"].(map[string]any)["finalizers"] = []any{"x"}
			return o
		}(), old: base, want: "field_cannot_change"},
		{name: "26 a person deletes", req: gmReq("DELETE", "usergroups", "UserGroup", pns, ada), old: base, want: "use_state_absent"},
		{name: "27 another person deletes", req: gmReq("DELETE", "usergroups", "UserGroup", pns, other), old: base, want: "use_state_absent"},
		{name: "28 the garbage collector deletes", req: gmReq("DELETE", "usergroups", "UserGroup", pns, "system:serviceaccount:kube-system:generic-garbage-collector"), old: base},
		{name: "28 the namespace controller deletes", req: gmReq("DELETE", "usergroups", "UserGroup", "tenant-a", "system:serviceaccount:kube-system:namespace-controller"), old: base},
		{name: "28 another kube-system ServiceAccount is a person", req: gmReq("DELETE", "usergroups", "UserGroup", pns, "system:serviceaccount:kube-system:replicaset-controller"), old: base, want: "use_state_absent"},
		{name: "29 a status write by a person", req: withSub(update(ada), "status"), obj: base, old: base, want: "field_cannot_change"},
	}
}

func gmRuleCases() []gmCase {
	create := func(user, ns string, groups ...string) map[string]any {
		return gmReq("CREATE", "groupmappingrules", "GroupMappingRule", ns, user, groups...)
	}
	update := func(user string) map[string]any {
		return gmReq("UPDATE", "groupmappingrules", "GroupMappingRule", pns, user)
	}
	base := rule(pns, "/tenants/acme", "upstream-oidc", false)
	return []gmCase{
		{name: "30 a rule", req: create(ada, pns), obj: base},
		{name: "31 on a platform group", req: create(ada, pns), obj: rule(pns, "/ops", "upstream-oidc", false)},
		{name: "32 on a privileged group", req: create(ada, pns), obj: rule(pns, "/admins", "upstream-oidc", false), want: "privileged_group"},
		{name: "32 on a privileged group, includeParents", req: create(ada, pns), obj: rule(pns, "/admins", "upstream-oidc", true), want: "privileged_group"},
		{name: "33 includeParents reaches a privileged group above", req: create(ada, pns), obj: rule(pns, "/tenants/acme", "upstream-oidc", true), want: "privileged_group"},
		{name: "33 includeParents reaches a privileged group deeper", req: create(ada, pns), obj: rule(pns, "/tenants/acme/dev/ops", "upstream-oidc", true), want: "privileged_group"},
		{name: "34 includeParents reaching only platform groups", req: create(ada, pns), obj: rule(pns, "/ops/x", "upstream-oidc", true)},
		{name: "34b a group under a privileged one, without includeParents", req: create(ada, pns), obj: rule(pns, "/admins/sub", "upstream-oidc", false)},
		{name: "34c a group under a privileged one, with includeParents", req: create(ada, pns), obj: rule(pns, "/admins/sub", "upstream-oidc", true), want: "privileged_group"},
		{name: "35 a provider not offered", req: create(ada, pns), obj: rule(pns, "/ops", "other", false), want: "provider_not_assigned"},
		{name: "36 no GroupScope: refused", req: create(ada, pns), obj: base, noScope: true, want: "provider_not_assigned"},
		{name: "37 in another namespace", req: create(ada, "tenant-a"), obj: rule("tenant-a", "/ops", "upstream-oidc", false), want: "outside_your_tenant"},
		{name: "38 not an administrator", req: create(other, pns), obj: base, want: "outside_your_tenant"},
		{name: "39 group changes", req: update(ada), obj: setSpec(base, "group", "/ops"), old: base, want: "field_cannot_change"},
		{name: "39 provider changes", req: update(ada), obj: setSpec(base, "identityProvider", "upstream-saml"), old: base, want: "field_cannot_change"},
		{name: "39 attribute changes", req: update(ada), obj: setSpec(base, "attribute", "unit"), old: base, want: "field_cannot_change"},
		{name: "39 value changes", req: update(ada), obj: setSpec(base, "value", "ops"), old: base, want: "field_cannot_change"},
		{name: "39 includeParents changes", req: update(ada), obj: setSpec(base, "includeParents", true), old: base, want: "field_cannot_change"},
		{name: "40 removal is always allowed", req: update(ada), obj: setSpec(base, "state", "Absent"), old: base},
		{name: "40 removal of a rule on a privileged group is allowed too", req: update(ada), obj: setSpec(rule(pns, "/admins", "upstream-oidc", false), "state", "Absent"), old: rule(pns, "/admins", "upstream-oidc", false)},
		{name: "41 delete by an administrator", req: gmReq("DELETE", "groupmappingrules", "GroupMappingRule", pns, ada), old: base, want: "use_state_absent"},
	}
}

func gmMembershipCases() []gmCase {
	create := func(user, ns string, groups ...string) map[string]any {
		return gmReq("CREATE", "groupmemberships", "GroupMembership", ns, user, groups...)
	}
	update := func(user string) map[string]any {
		return gmReq("UPDATE", "groupmemberships", "GroupMembership", pns, user)
	}
	base := membership(pns, "bob", "/ops", "krateo")
	childShape := func(ns string) map[string]any {
		// The shape the self-service chart writes: a top-level group named after the instance, a client secret
		// reference in another namespace, a realm that is not the platform's.
		return obj("GroupMembership", ns, "child-owner.inst-member", map[string]any{
			"username": "owner", "group": "/child:owner.inst:member", "state": "Present",
			"identityProvider": map[string]any{"realm": "child-realm", "baseURL": "https://kc.example.com", "clientID": "il",
				"clientSecretRef": map[string]any{"name": "idp", "namespace": "other-ns", "key": "secret"}},
		}, map[string]any{"labels": map[string]any{"identity.krateo.io/user": "owner", "app.kubernetes.io/managed-by": "Helm"}})
	}
	return []gmCase{
		{name: "42 a membership", req: create(ada, pns), obj: base},
		{name: "43 into a privileged group", req: create(ada, pns), obj: membership(pns, "bob", "/admins", "krateo"), want: "privileged_group"},
		{name: "44 a bare group name", req: create(ada, pns), obj: membership(pns, "bob", "ops", "krateo"), want: "invalid_name"},
		{name: "45 another realm", req: create(ada, pns), obj: membership(pns, "bob", "/ops", "other"), want: "field_cannot_change"},
		{name: "46 created with state Absent", req: create(ada, pns), obj: setSpec(base, "state", "Absent"), want: "field_cannot_change"},
		{name: "47 an administrator in a tenant's namespace", req: create(ada, "tenant-a"), obj: membership("tenant-a", "bob", "/ops", "krateo"), want: "outside_your_tenant"},
		{name: "48 a tenant's own ServiceAccount", req: create("system:serviceaccount:tenant-a:exampleapps-v0-2-164", "tenant-a"), obj: childShape("tenant-a"), want: "outside_your_tenant"},
		{name: "49 not an administrator", req: create(other, pns), obj: base, want: "outside_your_tenant"},
		{name: "50 the child-platforms controller, the real shape, in a tenant's namespace", req: create("system:serviceaccount:krateo-system:exampleapps-v0-2-164", "tenant-a"), obj: childShape("tenant-a")},
		{name: "51 the same name in the tenant's namespace", req: create("system:serviceaccount:tenant-a:exampleapps-v0-2-164", "tenant-a"), obj: childShape("tenant-a"), want: "outside_your_tenant"},
		{name: "52 another prefix", req: create("system:serviceaccount:krateo-system:exampleapp-v0-2-164", "tenant-a"), obj: childShape("tenant-a"), want: "outside_your_tenant"},
		{name: "52b the prefix of a longer namespace name", req: create("system:serviceaccount:krateo-system-evil:exampleapps-v0", "tenant-a"), obj: childShape("tenant-a"), want: "outside_your_tenant"},
		{name: "53 the realm chart's controller into a privileged group", req: create("system:serviceaccount:krateo-system:composition-realm-v0-1-0", pns), obj: membership(pns, "root", "/admins", "krateo")},
		{name: "54 a trusted user", req: create("installer", pns), obj: membership(pns, "root", "/admins", "krateo")},
		{name: "54 a member of a trusted group", req: create("carol", pns, "/installers"), obj: membership(pns, "root", "/admins", "krateo")},
		{name: "55 an unlisted user into a privileged group", req: create("carol", pns), obj: membership(pns, "root", "/admins", "krateo"), want: "outside_your_tenant"},
		{name: "56 the removal of a person, and back", req: update(ada), obj: setSpec(base, "state", "Absent"), old: base},
		{name: "56 back to Present", req: update(ada), obj: base, old: setSpec(base, "state", "Absent")},
		{name: "57 removal of an unstamped membership of a privileged group", req: update(ada), obj: setSpec(membership(pns, "root", "/admins", "krateo"), "state", "Absent"), old: membership(pns, "root", "/admins", "krateo"), want: "privileged_group"},
		{name: "58 username changes", req: update(ada), obj: setSpec(base, "username", "eve"), old: base, want: "field_cannot_change"},
		{name: "58 group changes", req: update(ada), obj: setSpec(base, "group", "/ops/x"), old: base, want: "field_cannot_change"},
		{name: "59 delete by a person", req: gmReq("DELETE", "groupmemberships", "GroupMembership", pns, ada), old: base, want: "use_state_absent"},
		{name: "59 delete by a tenant's own ServiceAccount", req: gmReq("DELETE", "groupmemberships", "GroupMembership", "tenant-a", "system:serviceaccount:tenant-a:x"), old: childShape("tenant-a"), want: "use_state_absent"},
		{name: "59 delete by the namespace controller keeps working", req: gmReq("DELETE", "groupmemberships", "GroupMembership", "tenant-a", "system:serviceaccount:kube-system:namespace-controller"), old: childShape("tenant-a")},
		{name: "60 a person's object with forged Helm and composition labels is still a person's", req: create(other, "tenant-a"),
			obj: labelled(labelled(base, "app.kubernetes.io/managed-by", "Helm"), "krateo.io/composition-id", "x"), want: "outside_your_tenant"},
		{name: "61 a stamp added to an unstamped membership", req: update(ada), obj: stamped(setSpec(base, "x", "y"), map[string]any{"identity.krateo.io/created-by": "root"}), old: base, want: "field_cannot_change"},
	}
}

func gmScopeCases() []gmCase {
	scope := obj("GroupScope", pns, "default", map[string]any{})
	return []gmCase{
		{name: "62 create by an administrator", req: gmReq("CREATE", "groupscopes", "GroupScope", pns, ada), obj: scope, want: "field_cannot_change"},
		{name: "62 update by a person", req: gmReq("UPDATE", "groupscopes", "GroupScope", pns, other), obj: scope, old: scope, want: "field_cannot_change"},
		{name: "62 status update by an administrator", req: withSub(gmReq("UPDATE", "groupscopes", "GroupScope", pns, ada), "status"), obj: scope, old: scope, want: "field_cannot_change"},
		{name: "62 delete by an administrator", req: gmReq("DELETE", "groupscopes", "GroupScope", pns, ada), old: scope, want: "use_state_absent"},
		{name: "63 the controller writes it", req: gmReq("UPDATE", "groupscopes", "GroupScope", pns, "system:serviceaccount:krateo-system:identity-lifecycle-controller"), obj: scope, old: scope},
		{name: "63 the controller writes its status", req: withSub(gmReq("UPDATE", "groupscopes", "GroupScope", pns, "system:serviceaccount:krateo-system:identity-lifecycle-controller"), "status"), obj: scope, old: scope},
	}
}

// The mutation stamps a person and never a trusted writer; the stamp of a state change carries the request uid and the time.
func TestGroupManagementStamps(t *testing.T) {
	r := newRig(t)
	base := userGroup(pns, "/tenants", "acme")
	st := r.stamps(gmReq("CREATE", "usergroups", "UserGroup", pns, ada), base, nil)
	if len(st) != 1 || st["identity.krateo.io/created-by"] != ada {
		t.Fatalf("create stamps: %v", st)
	}
	st = r.stamps(gmReq("UPDATE", "usergroups", "UserGroup", pns, ada), setSpec(base, "state", "Absent"), base)
	want := map[string]any{
		"identity.krateo.io/state-by": ada, "identity.krateo.io/state-value": "Absent",
		"identity.krateo.io/state-at": "2026-12-21T22:00:00Z",
	}
	if len(st) != len(want) {
		t.Fatalf("state stamps: %v", st)
	}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s = %v, want %v", k, st[k], v)
		}
	}
	if st := r.stamps(gmReq("UPDATE", "usergroups", "UserGroup", pns, ada), setSpec(base, "description", "x"), base); st != nil {
		t.Errorf("a description edit is stamped: %v", st)
	}
	for _, trusted := range []string{
		"system:serviceaccount:krateo-system:identity-lifecycle-controller",
		"system:serviceaccount:krateo-system:exampleapps-v0-2-164",
		"installer",
	} {
		if st := r.stamps(gmReq("CREATE", "groupmemberships", "GroupMembership", pns, trusted), membership(pns, "a", "/ops", "krateo"), nil); st != nil {
			t.Errorf("%s is stamped: %v", trusted, st)
		}
	}
	if st := r.stamps(withSub(gmReq("UPDATE", "usergroups", "UserGroup", pns, ada), "status"), base, base); st != nil {
		t.Errorf("a status write is stamped: %v", st)
	}
}

// Nothing is trusted that the values did not name: with no trustedWriters, the child-platform controller is a person.
func TestGroupManagementNothingTrustedByDefault(t *testing.T) {
	mut, val, _ := renderGM(t, strings.Replace(gmValues, "  trustedWriters:", "  trustedWritersOff:", 1)[:strings.Index(gmValues, "  trustedWriters:")])
	r := &gmRig{t: t, mut: mut, val: val, scopes: platformScope()}
	got := r.admit(gmReq("CREATE", "groupmemberships", "GroupMembership", "tenant-a", "system:serviceaccount:krateo-system:exampleapps-v0-2-164"),
		membership("tenant-a", "a", "/ops", "krateo"), nil)
	if len(got) == 0 {
		t.Fatal("a ServiceAccount nobody trusted was admitted")
	}
}
