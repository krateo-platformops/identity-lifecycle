package accountinvitation

import (
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

func TestOptionsFromEnv(t *testing.T) {
	ar := &option.AccessRequestOptions{}
	on := func(more ...string) map[string]string {
		m := map[string]string{"ENABLED": "true", "ALLOWED_GROUPS": `["/a"]`, "PROTECTED_GROUPS": `["admins"]`}
		for i := 0; i+1 < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name string
		env  map[string]string
		ar   *option.AccessRequestOptions
		want *option.AccountInvitationOptions
		err  string
	}{
		{"off", nil, nil, nil, ""},
		{"on", map[string]string{"ENABLED": "true", "ALLOWED_GROUPS": `["/a","/b/c"]`, "PROTECTED_GROUPS": `["admins"]`}, ar,
			&option.AccountInvitationOptions{AllowedGroups: []string{"/a", "/b/c"}, ProtectedGroups: []string{"admins"}}, ""},
		{"without access requests", map[string]string{"ENABLED": "true"}, nil, nil, "needs the AccessRequest"},
		{"the protected groups missing", map[string]string{"ENABLED": "true", "ALLOWED_GROUPS": `["/a"]`}, ar, nil, "PROTECTED_GROUPS is required"},
		{"not a list", map[string]string{"ENABLED": "true", "ALLOWED_GROUPS": `["/a"]`, "PROTECTED_GROUPS": "admins"}, ar, nil, "not a JSON list"},
		{"the period", on("RETENTION_AFTER", "72h"), &option.AccessRequestOptions{EmailLifespan: 72 * time.Hour},
			&option.AccountInvitationOptions{AllowedGroups: []string{"/a"}, ProtectedGroups: []string{"admins"}, RetentionAfter: 72 * time.Hour}, ""},
		{"a period that is no duration", on("RETENTION_AFTER", "30d"), ar, nil, "is not a duration"},
		{"a period below a day", on("RETENTION_AFTER", "23h59m"), ar, nil, "at least 24h"},
		{"a negative period", on("RETENTION_AFTER", "-48h"), ar, nil, "at least 24h"},
		{"a period shorter than the link", on("RETENTION_AFTER", "71h"), &option.AccessRequestOptions{EmailLifespan: 72 * time.Hour}, nil, "must not be shorter"},
		{"a bare name allowed", map[string]string{"ENABLED": "true", "ALLOWED_GROUPS": `["a"]`, "PROTECTED_GROUPS": "[]"}, ar, nil, "full path"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(EnvPrefix+k, v)
			}
			got, err := OptionsFromEnv(c.ar)
			if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
				t.Fatalf("got error %v, want %q", err, c.err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// The mail asks for what the installation sets, all of it, in that order.
func TestMailActionsReachTheMail(t *testing.T) {
	want := []string{"VERIFY_EMAIL", "UPDATE_PASSWORD", "CONFIGURE_TOTP"}
	ar := &option.AccessRequestOptions{EmailActions: want, EmailLifespan: time.Hour, EmailClientID: "portal", KeycloakRealm: "r"}
	w := newWorld(t, nil)
	set := settingsOf(ar, &option.AccountInvitationOptions{AllowedGroups: []string{"/team-a", "/team-b"}}, time.Minute)
	w.opts.Mail = set.Mail
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	if !reflect.DeepEqual(w.asked.Actions, want) || w.asked.Lifespan != time.Hour || w.asked.ClientID != "portal" {
		t.Fatalf("the mail asks for %+v", w.asked)
	}
	if set.Realm != "r" || !set.Rules.Admits("/team-a/x") {
		t.Fatalf("got %+v", set)
	}
}

// The controller's own status writes must not wake it, or a stored wait is worth nothing.
func TestWhatWakesIt(t *testing.T) {
	old := &v1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Generation: 1}}
	update := func(change func(*v1alpha1.AccountInvitation)) bool {
		n := old.DeepCopy()
		change(n)
		return invitationEvents.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: n})
	}
	if update(func(i *v1alpha1.AccountInvitation) { i.Status.Phase, i.ResourceVersion = "MailSent", "2" }) {
		t.Error("a status write wakes it")
	}
	if update(func(i *v1alpha1.AccountInvitation) { i.Finalizers = []string{v1alpha1.Finalizer} }) {
		t.Error("its own finalizer wakes it")
	}
	if !update(func(i *v1alpha1.AccountInvitation) {
		i.Annotations = map[string]string{v1alpha1.AnnotationResend: "1"}
	}) {
		t.Error("a resend does not wake it")
	}
	if !update(func(i *v1alpha1.AccountInvitation) { i.Generation = 2 }) {
		t.Error("a deletion does not wake it")
	}

	gm := &groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Annotations: map[string]string{AnnotationInvitation: "ada"}}}
	now := gm.DeepCopy()
	now.Status.Member = ptr.To(true)
	if !membershipReported.Update(event.UpdateEvent{ObjectOld: gm, ObjectNew: now}) || membershipReported.Update(event.UpdateEvent{ObjectOld: gm, ObjectNew: gm}) {
		t.Error("want a change of the member flag to wake it, and nothing else")
	}
	if !membershipReported.Delete(event.DeleteEvent{Object: gm}) {
		t.Error("a membership that is gone does not wake a withdrawal")
	}
	if got := invitationOf(ns)(t.Context(), gm); len(got) != 1 || got[0].Name != "ada" {
		t.Errorf("mapped to %v", got)
	}
	if got := invitationOf("elsewhere")(t.Context(), gm); got != nil {
		t.Errorf("another namespace mapped to %v", got)
	}
}
