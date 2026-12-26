package provisioning

import (
	"context"
	"errors"
	"fmt"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/krateo-platformops/audit"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The records and the whole flow are tested through the controllers that use the
// steps; here are the answers a controller decides by.

const attribute = "made-for"

var person = Request{Cause: audit.CauseRef{UID: "uid-1"}, UIDAttribute: attribute, Username: "ada", Email: "ada@example.com"}

type gateway struct {
	idp.UserGateway
	created idp.NewUser
	err     error
	users   []idp.User
}

func (g *gateway) CreateUser(_ context.Context, u idp.NewUser) (string, idp.Write, error) {
	g.created = u
	if g.err != nil {
		return "", idp.Write{}, g.err
	}
	return "id-1", idp.Write{Method: "POST", Status: 201}, nil
}

func (g *gateway) UsersWithAttribute(context.Context, string, string) ([]idp.User, error) {
	return g.users, g.err
}

func TestCreateUser(t *testing.T) {
	g := &gateway{}
	s := &Steps{Gateway: g}
	id, exists, err := s.CreateUser(context.Background(), person)
	if id != "id-1" || exists || err != nil {
		t.Fatalf("created: got %q %v %v", id, exists, err)
	}
	if v := g.created.Attributes[attribute]; len(v) != 1 || v[0] != "uid-1" {
		t.Fatalf("the user does not carry the UID: %v", g.created.Attributes)
	}
	g.err = fmt.Errorf("answered 409: %w", idp.ErrUserExists)
	if id, exists, err = s.CreateUser(context.Background(), person); id != "" || !exists || err != nil {
		t.Fatalf("a taken name: got %q %v %v", id, exists, err)
	}
	g.err = errors.New("no answer")
	if _, exists, err = s.CreateUser(context.Background(), person); exists || err == nil {
		t.Fatalf("a failure: got exists %v, error %v", exists, err)
	}
}

func TestOwnUser(t *testing.T) {
	user := func(id, name string, uids ...string) idp.User {
		return idp.User{ID: id, Username: name, Attributes: map[string][]string{attribute: uids}}
	}
	for _, c := range []struct {
		name  string
		users []idp.User
		want  string
	}{
		{"none", nil, ""},
		{"the one that carries the UID", []idp.User{user("a", "ada", "uid-1")}, "a"},
		{"another UID", []idp.User{user("a", "ada", "uid-2")}, ""},
		{"two values", []idp.User{user("a", "ada", "uid-1", "uid-2")}, ""},
		{"another username", []idp.User{user("a", "eve", "uid-1")}, ""},
		{"two users with the UID", []idp.User{user("a", "ada", "uid-1"), user("b", "ada", "uid-1")}, ""},
	} {
		got, err := (&Steps{Gateway: &gateway{users: c.users}}).OwnUser(context.Background(), person)
		if err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (c.want == "") || got != nil && got.ID != c.want {
			t.Errorf("%s: got %v, want %q", c.name, got, c.want)
		}
	}
	noUID := person
	noUID.Cause.UID = ""
	if got, _ := (&Steps{Gateway: &gateway{users: []idp.User{user("a", "ada", "")}}}).OwnUser(context.Background(), noUID); got != nil {
		t.Errorf("an object without a UID owns %v", got)
	}
}

func TestSignedIn(t *testing.T) {
	you := func(signedIn string) authn.Verdict {
		return authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByYou, SignedIn: signedIn}
	}
	for _, c := range []struct {
		name          string
		v             authn.Verdict
		err           error
		off, reserves SignIn // names never reserved, names reserved
	}{
		{"signed in", you(authn.SignedInYes), nil, HasSignedIn, HasSignedIn},
		{"only reserved", you(authn.SignedInNo), nil, NotSignedIn, NotSignedIn},
		{"an authn that does not say", you(authn.SignedInUnknown), nil, HasSignedIn, SignInUnknown},
		{"available", authn.Verdict{Available: true}, nil, NotSignedIn, NotSignedIn},
		{"claimed by another", authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByAnother}, nil, NotSignedIn, NotSignedIn},
		{"held without a claim", authn.Verdict{Reason: authn.ReasonNameHeldLegacy}, nil, NotSignedIn, NotSignedIn},
		{"no answer", you(authn.SignedInYes), errors.New("503"), SignInUnknown, SignInUnknown},
	} {
		if got := SignedIn(c.v, c.err, false); got != c.off {
			t.Errorf("%s, never reserved: got %d, want %d", c.name, got, c.off)
		}
		if got := SignedIn(c.v, c.err, true); got != c.reserves {
			t.Errorf("%s, reserved: got %d, want %d", c.name, got, c.reserves)
		}
	}
}

type reservations struct {
	res  authn.Result
	asks []string
}

func (f *reservations) Reserve(_ context.Context, name string, c authn.Claimant) (authn.Result, authn.Write) {
	f.asks = append(f.asks, "reserve "+name+" "+c.Subject)
	return f.res, authn.Write{}
}

func (f *reservations) Release(_ context.Context, name string, c authn.Claimant) (authn.Result, authn.Write) {
	f.asks = append(f.asks, "release "+name+" "+c.Subject)
	return f.res, authn.Write{}
}

func TestReserve(t *testing.T) {
	f := &reservations{res: authn.Result{Outcome: authn.Off}}
	s := &Steps{Reservations: f}
	c := authn.Claimant{Subject: "id-1"}
	if !s.Reserve(context.Background(), person, c).Done() || !s.Release(context.Background(), person, c).Done() {
		t.Fatal("switched off: want done")
	}
	if fmt.Sprint(f.asks) != "[reserve ada id-1 release ada id-1]" {
		t.Fatalf("asked %v", f.asks)
	}
}

func TestMailFailureReason(t *testing.T) {
	for want, w := range map[string]idp.Write{
		"not_sent":  {},
		"no_answer": {Method: "PUT"},
		"http_500":  {Method: "PUT", Status: 500},
	} {
		if got := MailFailureReason(w); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestJoin(t *testing.T) {
	sch := runtime.NewScheme()
	if err := groupmembershipv1alpha1.SchemeBuilder.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	spec := groupmembershipv1alpha1.GroupMembershipSpec{Username: "ada", Group: "/team-a",
		IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: "r"}}
	refused := commonv1.Condition{Type: groupmembershipv1alpha1.TypeAdmitted, Status: metav1.ConditionFalse, Reason: groupmembershipv1alpha1.ReasonNotAdmitted}
	member := func(gm *groupmembershipv1alpha1.GroupMembership) {
		gm.Status.Member, gm.Status.Phase = ptr.To(true), groupmembershipv1alpha1.PhaseMember
	}
	for _, c := range []struct {
		name    string
		have    func(*groupmembershipv1alpha1.GroupMembership) // nil: there is none
		want    JoinState
		created bool
	}{
		{"none yet", nil, JoinPending, true},
		{"not observed yet", func(*groupmembershipv1alpha1.GroupMembership) {}, JoinPending, false},
		{"a member", member, JoinMember, false},
		{"member, but the phase is not", func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Status.Member = ptr.To(true) }, JoinPending, false},
		{"not admitted", func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Status.SetConditions(refused) }, JoinNotAdmitted, false},
		{"a member of another group", func(gm *groupmembershipv1alpha1.GroupMembership) { member(gm); gm.Spec.Group = "/team-b" }, JoinConflict, false},
		{"a member, but on its way out", func(gm *groupmembershipv1alpha1.GroupMembership) {
			member(gm)
			gm.Finalizers, gm.DeletionTimestamp = []string{"test/leave"}, ptr.To(metav1.Now())
		}, JoinPending, false},
		{"another user's", func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Spec.Username = "eve" }, JoinConflict, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(sch)
			if c.have != nil {
				gm := NewMembership("ns", "ada-join", spec)
				c.have(gm)
				b = b.WithObjects(gm)
			}
			kube := b.Build()
			want := NewMembership("ns", "ada-join", spec)
			got, err := (&Steps{Kube: kube, Reader: kube}).Join(context.Background(), Request{}, want)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != c.want || got.Created != c.created {
				t.Fatalf("got state %d, created %v; want %d, %v", got.State, got.Created, c.want, c.created)
			}
			held := &groupmembershipv1alpha1.GroupMembership{}
			if err := kube.Get(context.Background(), client.ObjectKeyFromObject(want), held); err != nil {
				t.Fatal(err)
			}
			if c.want == JoinConflict && SameMembership(held.Spec, spec) {
				t.Fatal("the other membership was overwritten")
			}
			if c.created && len(held.OwnerReferences) != 0 {
				t.Fatal("the GroupMembership has an owner")
			}
		})
	}
}
