package record

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// store is a Kube over the objects, with the field owners of its patches and the answer of its next writes.
type store struct {
	Kube
	c      client.Client
	owners []string
	writes int
	fail   error
	before func() // runs once, before the next patch
}

func newStore(t *testing.T, objects ...client.Object) *store {
	t.Helper()
	s := &store{}
	s.c = fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objects...).WithStatusSubresource(&userlifecyclev1alpha1.UserLifecycle{}).Build()
	s.Kube = Kube{Now: func() time.Time { return now }, IdentityProvider: &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com"},
		Client: interceptor.NewClient(s.c.(client.WithWatch), interceptor.Funcs{
			Create: func(ctx context.Context, w client.WithWatch, o client.Object, opts ...client.CreateOption) error {
				s.writes++
				if s.fail != nil {
					return s.fail
				}
				return w.Create(ctx, o, opts...)
			},
			Patch: func(ctx context.Context, w client.WithWatch, o client.Object, p client.Patch, opts ...client.PatchOption) error {
				s.writes++
				po := &client.PatchOptions{}
				s.owners = append(s.owners, po.ApplyOptions(opts).FieldManager)
				if f := s.before; f != nil {
					s.before = nil
					f()
				}
				if s.fail != nil {
					return s.fail
				}
				return w.Patch(ctx, o, p, opts...)
			},
		})}
	return s
}

func (s *store) object(t *testing.T) *userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	l := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := s.c.List(context.Background(), l); err != nil || len(l.Items) != 1 {
		t.Fatalf("%d objects, %v", len(l.Items), err)
	}
	return &l.Items[0]
}

func (s *store) record(t *testing.T) Record {
	t.Helper()
	return s.fromObject(s.object(t))
}

func lifecycle(state string, requested bool) *userlifecyclev1alpha1.UserLifecycle {
	return &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "jo"},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "jo.example", State: state, AccountDeletionRequested: requested,
			IdentityProvider: &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com"}}}
}

// The end of access and the request are one write, whatever is there: there is no state with one of them alone.
func TestARequestIsOneWrite(t *testing.T) {
	for name, objects := range map[string][]client.Object{
		"no record":    nil,
		"active":       {lifecycle(userlifecyclev1alpha1.StateActive, false)},
		"access ended": {lifecycle(userlifecyclev1alpha1.StateDeactivated, false)},
	} {
		s := newStore(t, objects...)
		var there *Record
		if objects != nil {
			r := s.record(t)
			there = &r
		}
		r, err := s.RequestDeletion(context.Background(), "jo.example", there, "ada")
		if err != nil || !r.DeletionRequested || r.State != userlifecyclev1alpha1.StateDeactivated || r.RequestedBy != "ada" || s.writes != 1 {
			t.Errorf("%s: %+v, %d writes, %v", name, r, s.writes, err)
		}
		if o := s.object(t); !o.Spec.AccountDeletionRequested || o.Spec.State != userlifecyclev1alpha1.StateDeactivated || o.Spec.IdentityProvider == nil {
			t.Errorf("%s: stored %+v", name, o.Spec)
		}
	}
}

// Ending access alone never asks for a deletion.
func TestEndingAccessRequestsNoDeletion(t *testing.T) {
	s := newStore(t)
	if r, err := s.Create(context.Background(), "jo.example", "ada"); err != nil || r.DeletionRequested || s.object(t).Spec.AccountDeletionRequested {
		t.Fatalf("%+v %v", r, err)
	}
	s = newStore(t, lifecycle(userlifecyclev1alpha1.StateActive, false))
	if r, err := s.SetState(context.Background(), s.record(t), userlifecyclev1alpha1.StateDeactivated, "ada"); err != nil || r.DeletionRequested {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestAWithdrawalLeavesTheState(t *testing.T) {
	for _, state := range []string{userlifecyclev1alpha1.StateDeactivated, userlifecyclev1alpha1.StateActive} {
		s := newStore(t, lifecycle(state, true))
		r, err := s.WithdrawDeletion(context.Background(), s.record(t), "bo")
		if err != nil || r.DeletionRequested || r.State != state || r.RequestedBy != "bo" || s.writes != 1 {
			t.Errorf("%s: %+v %v", state, r, err)
		}
		if s.object(t).Spec.AccountDeletionRequested {
			t.Errorf("%s: still stored", state)
		}
	}
}

// The time the API server notes for the writer of the state must not move with a request or a withdrawal that leaves the
// state as it is.
func TestTheOwnerOfTheState(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, lifecycle(userlifecyclev1alpha1.StateActive, false))
	step := func(r Record, err error) Record {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := s.record(t)
	r = step(s.RequestDeletion(ctx, "jo.example", &r, "ada")) // changes the state
	r = step(s.WithdrawDeletion(ctx, r, "ada"))
	r = step(s.RequestDeletion(ctx, "jo.example", &r, "ada")) // leaves it
	step(s.SetState(ctx, r, userlifecyclev1alpha1.StateActive, "ada"))
	want := []string{"", deletionOwner, deletionOwner, ""}
	for i := range want {
		if len(s.owners) != len(want) || s.owners[i] != want[i] {
			t.Fatalf("owners %q, want %q", s.owners, want)
		}
	}
}

// A request and a withdrawal for somebody whose access ended long ago: the controller is given its time before a person is asked to look.
func TestANewGenerationOfAnOldState(t *testing.T) {
	wrote := func(manager, fields string, ago time.Duration) metav1.ManagedFieldsEntry {
		at := metav1.NewTime(now.Add(-ago))
		return metav1.ManagedFieldsEntry{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, Time: &at, FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: []byte(fields)}}
	}
	for name, c := range map[string]struct {
		manager string
		ago     time.Duration
		want    string
	}{
		"just now":         {deletionOwner, time.Minute, StateEnding},
		"and nobody works": {deletionOwner, 2 * time.Hour, StateNeedsAPerson},
		"by somebody else": {"other", time.Minute, StateNeedsAPerson},
	} {
		o := lifecycle(userlifecyclev1alpha1.StateDeactivated, false)
		o.Generation, o.Status.GrantsRemovedObservedGeneration = 3, 2
		o.ManagedFields = []metav1.ManagedFieldsEntry{wrote("people", `{"f:spec":{"f:state":{}}}`, 100*time.Hour), wrote(c.manager, `{"f:metadata":{}}`, c.ago)}
		r := Kube{}.fromObject(o)
		if v := StateOf(Match{Records: []Record{r}}, true, AccountDisabled, now); v.State != c.want {
			t.Errorf("%s: %s, want %s", name, v.State, c.want)
		}
	}
}

// The controller records the deletion between the read and the write: the withdrawal comes too late and is not written.
func TestAWithdrawalThatComesTooLate(t *testing.T) {
	ctx := context.Background()
	at := metav1.NewTime(now)
	for name, d := range map[string]userlifecyclev1alpha1.AccountDeletionStatus{
		"recorded":             {State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &at},
		"recorded, and failed": {State: userlifecyclev1alpha1.AccountDeletionBlocked, IntentRecordedAt: &at},
		"about to be recorded": {State: userlifecyclev1alpha1.AccountDeletionDeleting},
		"done":                 {State: userlifecyclev1alpha1.AccountDeletionDeleted, DeletedAt: &at},
	} {
		s := newStore(t, lifecycle(userlifecyclev1alpha1.StateDeactivated, true))
		before := s.record(t)
		write := func() {
			o := s.object(t)
			o.Status.AccountDeletion = &d
			if err := s.c.Status().Update(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		s.before = write
		if _, err := s.WithdrawDeletion(ctx, before, "ada"); !errors.Is(err, ErrChanged) || !s.object(t).Spec.AccountDeletionRequested {
			t.Errorf("%s in between: %v, requested %v", name, err, s.object(t).Spec.AccountDeletionRequested)
		}
		writes := s.writes
		if _, err := s.WithdrawDeletion(ctx, s.record(t), "ada"); !errors.Is(err, ErrChanged) || s.writes != writes {
			t.Errorf("%s before: %v, %d writes", name, err, s.writes-writes)
		}
	}
	// The control: a status that says something else in between does not stop it.
	s := newStore(t, lifecycle(userlifecyclev1alpha1.StateDeactivated, true))
	s.before = func() {
		o := s.object(t)
		o.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionWaiting, DueAt: &at}
		if err := s.c.Status().Update(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := s.WithdrawDeletion(ctx, s.record(t), "ada"); err != nil || r.DeletionRequested || s.writes != 2 {
		t.Errorf("waiting in between: %+v, %d writes, %v", r, s.writes, err)
	}
}

// A request, or the record of the deletion, that comes between the look and the write keeps the person from being brought back, and the
// request stays.
func TestBroughtBackTooLate(t *testing.T) {
	ctx := context.Background()
	at := metav1.NewTime(now)
	gk := schema.GroupKind{Group: "identity.krateo.io", Kind: "UserLifecycle"}
	spec := func(t *testing.T, s *store) {
		o := s.object(t)
		o.Spec.AccountDeletionRequested = true
		if err := s.c.Update(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		before func(*testing.T, *store)
		fail   error
		want   error
	}{
		"requested":                         {spec, nil, ErrDeletionRequested},
		"requested, the API server says so": {spec, apierrors.NewInvalid(gk, "jo", nil), ErrDeletionRequested},
		"refused for another reason":        {nil, apierrors.NewInvalid(gk, "jo", nil), ErrRefused},
		"recorded": {func(t *testing.T, s *store) {
			o := s.object(t)
			o.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &at}
			if err := s.c.Status().Update(ctx, o); err != nil {
				t.Fatal(err)
			}
		}, nil, ErrChanged},
	} {
		s := newStore(t, lifecycle(userlifecyclev1alpha1.StateDeactivated, false))
		r := s.record(t)
		if c.before != nil {
			s.before = func() { c.before(t, s) }
		}
		s.fail = c.fail
		_, err := s.SetState(ctx, r, userlifecyclev1alpha1.StateActive, "ada")
		if !errors.Is(err, c.want) || errors.Is(err, ErrDeletionRequested) != (c.want == ErrDeletionRequested) {
			t.Errorf("%s: %v", name, err)
		}
		if o := s.object(t); o.Spec.State != userlifecyclev1alpha1.StateDeactivated || o.Spec.AccountDeletionRequested != (c.want == ErrDeletionRequested) {
			t.Errorf("%s: stored %+v", name, o.Spec)
		}
	}
	// The control: with nothing in between the person comes back.
	s := newStore(t, lifecycle(userlifecyclev1alpha1.StateDeactivated, false))
	if r, err := s.SetState(ctx, s.record(t), userlifecyclev1alpha1.StateActive, "ada"); err != nil || r.State != userlifecyclev1alpha1.StateActive {
		t.Errorf("%+v %v", r, err)
	}
}

// What the API server sends back can be the whole object. The text of the error says what was wrong, without a name or a value.
func TestTheTextOfAnAPIError(t *testing.T) {
	ctx := context.Background()
	gk := schema.GroupKind{Group: "identity.krateo.io", Kind: "UserLifecycle"}
	gr := schema.GroupResource{Group: gk.Group, Resource: "userlifecycles"}
	const sent = `{"metadata":{"name":"object-of-jo","annotations":{"identity.krateo.io/requested-by":"ada"}},"spec":{"username":"jo.example"}}`
	refusal := func(list ...*field.Error) error { return apierrors.NewInvalid(gk, "object-of-jo", list) }
	for name, c := range map[string]struct {
		err  error
		want []string
	}{
		"a field the CRD does not have": {refusal(field.Invalid(field.NewPath("patch"), sent, `strict decoding error: unknown field "spec.accountDeletionRequested"`)),
			[]string{"422 Invalid", "patch FieldValueInvalid", "the CRD has no field spec.accountDeletionRequested"}},
		"the same, a new object": {apierrors.NewBadRequest(`UserLifecycle in version "v1alpha1" cannot be handled as a UserLifecycle: strict decoding error: unknown field "spec.accountDeletionRequested"`),
			[]string{"400 BadRequest", "the CRD has no field spec.accountDeletionRequested"}},
		"a rule of the CRD": {refusal(field.Invalid(field.NewPath("spec", "username"), "jo.example", "jo.example cannot be changed by ada")),
			[]string{"422 Invalid", "spec.username FieldValueInvalid"}},
		"a policy": {apierrors.NewForbidden(gr, "object-of-jo", errors.New("ValidatingAdmissionPolicy 'who-may' with binding 'who-may' denied request: ada may not change jo.example")),
			[]string{"403 Forbidden", "who-may"}},
		"no answer": {&url.Error{Op: "Patch", URL: "https://10.0.0.1/apis/identity.krateo.io/v1alpha1/userlifecycles/object-of-jo", Err: context.DeadlineExceeded},
			[]string{"deadline exceeded"}},
	} {
		s := newStore(t)
		s.fail = c.err
		_, created := s.RequestDeletion(ctx, "jo.example", nil, "ada")
		s = newStore(t, lifecycle(userlifecyclev1alpha1.StateActive, false))
		s.fail = c.err
		r := s.record(t)
		_, written := s.RequestDeletion(ctx, "jo.example", &r, "ada")
		for what, err := range map[string]error{"create": created, "write": written} {
			if !errors.Is(err, c.err) {
				t.Fatalf("%s, %s: the original is lost: %v", name, what, err)
			}
			for _, no := range []string{"jo.example", "object-of-jo", "ada"} {
				if strings.Contains(err.Error(), no) {
					t.Errorf("%s, %s: %q is in %q", name, what, no, err)
				}
			}
			for _, yes := range c.want {
				if !strings.Contains(err.Error(), yes) {
					t.Errorf("%s, %s: %q is not in %q", name, what, yes, err)
				}
			}
		}
	}
}

// An answer of the API server that it does not take the write is told from no answer.
func TestARefusedWrite(t *testing.T) {
	ctx := context.Background()
	gr := schema.GroupResource{Group: "identity.krateo.io", Resource: "userlifecycles"}
	for name, c := range map[string]struct {
		err     error
		refused bool
	}{
		"forbidden":   {apierrors.NewForbidden(gr, "jo", errors.New("policy")), true},
		"invalid":     {apierrors.NewInvalid(schema.GroupKind{Group: gr.Group, Kind: "UserLifecycle"}, "jo", nil), true},
		"bad request": {apierrors.NewBadRequest("unknown field"), true},
		"unavailable": {apierrors.NewServiceUnavailable("x"), false},
		"timeout":     {apierrors.NewTimeoutError("x", 1), false},
		"no answer":   {errors.New("connection reset"), false},
	} {
		s := newStore(t)
		s.fail = c.err
		_, created := s.RequestDeletion(ctx, "jo.example", nil, "ada")
		s = newStore(t, lifecycle(userlifecyclev1alpha1.StateActive, true))
		s.fail = c.err
		_, state := s.SetState(ctx, s.record(t), userlifecyclev1alpha1.StateDeactivated, "ada")
		_, withdrawn := s.WithdrawDeletion(ctx, s.record(t), "ada")
		for what, err := range map[string]error{"create": created, "state": state, "withdraw": withdrawn} {
			if errors.Is(err, ErrRefused) != c.refused || !errors.Is(err, c.err) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
	}
}

func TestWhereADeletionStands(t *testing.T) {
	due := metav1.NewTime(now.Add(24 * time.Hour))
	status := func(state, reason string) *userlifecyclev1alpha1.AccountDeletionStatus {
		return &userlifecyclev1alpha1.AccountDeletionStatus{State: state, Reason: reason, DueAt: &due}
	}
	recorded := status(userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionFailed)
	recorded.IntentRecordedAt = &due
	const ended, active = userlifecyclev1alpha1.StateDeactivated, userlifecyclev1alpha1.StateActive
	for name, c := range map[string]struct {
		state             string
		requested, paused bool
		observed          int64 // the generation the status is about; the object has 2
		status            *userlifecyclev1alpha1.AccountDeletionStatus
		want              string // "" for none
		code              string
		due               bool
	}{
		"nothing":                                {ended, false, false, 2, nil, "", "", false},
		"just requested":                         {ended, true, false, 1, nil, DeletionAsked, "", false},
		"requested, the date of an earlier spec": {ended, true, false, 1, status("Waiting", ""), DeletionAsked, "", false},
		"withdrawn, the date of an earlier spec": {ended, false, false, 1, status("Waiting", ""), "", "", false},
		"requested, with a date":                 {ended, true, false, 2, status("Waiting", ""), DeletionWaiting, "", true},
		"the general period":                     {ended, false, false, 2, status("Waiting", ""), DeletionWaiting, "", true},
		"held":                                   {ended, true, false, 2, status("Blocked", "LinkedToIdentityProvider"), DeletionHeld, "LinkedToIdentityProvider", true},
		"held for a reason that is new":          {ended, true, false, 2, status("Blocked", "SomethingNew"), DeletionHeld, "SomethingNew", true},
		"paused":                                 {ended, true, true, 2, status("Paused", ""), DeletionHeld, "Paused", true},
		"paused, and not seen yet":               {ended, true, true, 1, nil, DeletionHeld, "Paused", false},
		"paused since":                           {ended, true, true, 2, status("Waiting", ""), DeletionHeld, "Paused", true},
		"paused, the reason of a held one stays": {ended, true, true, 2, status("Blocked", "DeclaredUser"), DeletionHeld, "DeclaredUser", true},
		"being deleted, of an earlier spec":      {ended, true, false, 1, status("Deleting", ""), DeletionDeleting, "", true},
		"failed once, of an earlier spec":        {ended, true, false, 1, recorded, DeletionHeld, "DeleteFailed", true},
		"deleted":                                {ended, true, false, 1, status("Deleted", ""), DeletionDeleted, "", false},
		"requested of somebody active":           {active, true, false, 2, status("Waiting", ""), DeletionAsked, "", false},
	} {
		r := Record{State: c.state, Generation: 2, DeletionRequested: c.requested, DeletionPaused: c.paused}
		r.Status.GrantsRemovedObservedGeneration, r.Status.AccountDeletion = c.observed, c.status
		got := DeletionOf(Match{Records: []Record{r}})
		if c.want == "" {
			if got != nil {
				t.Errorf("%s: %+v", name, got)
			}
			continue
		}
		if got == nil || got.State != c.want || got.Code != c.code || got.Requested != c.requested || (got.DueAt != nil) != c.due || got.Text == "" {
			t.Errorf("%s: %+v", name, got)
		}
		if got != nil && got.DueAt != nil && !got.DueAt.Equal(due.Time) {
			t.Errorf("%s: due %v", name, got.DueAt)
		}
	}
}

// After the deletion the page speaks of the account only when the controller says that it exists again. What else holds the retirement of
// the usernames back is not about the account.
func TestADeletedAccountThatExistsAgain(t *testing.T) {
	for reason, code := range map[string]string{
		userlifecyclev1alpha1.ReasonRetirementAccountExists: CodeAccountExistsAgain,
		userlifecyclev1alpha1.ReasonUsernameNotRetired:      "",
		userlifecyclev1alpha1.ReasonRetirementOwnerObjects:  "",
		userlifecyclev1alpha1.ReasonRetirementUnreadable:    "",
		"": "",
	} {
		r := Record{State: userlifecyclev1alpha1.StateDeactivated, DeletionRequested: true}
		r.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleted}
		r.Status.UsernameRetirement = &userlifecyclev1alpha1.UsernameRetirementStatus{State: userlifecyclev1alpha1.RetirementBlocked, Reason: reason}
		want := deletionTexts[DeletionDeleted]
		if code != "" {
			want = deletionCodeTexts[code]
		}
		if got := DeletionOf(Match{Records: []Record{r}}); got == nil || got.State != DeletionDeleted || got.Code != code || got.Text != want || want == "" {
			t.Errorf("%q: %+v", reason, got)
		}
		// before the deletion is finished it says nothing of it
		r.Status.AccountDeletion.State, r.Status.GrantsRemovedObservedGeneration = userlifecyclev1alpha1.AccountDeletionWaiting, r.Generation
		if got := DeletionOf(Match{Records: []Record{r}}); got == nil || got.State != DeletionWaiting || got.Code != "" {
			t.Errorf("%q, waiting: %+v", reason, got)
		}
	}
}

// Nothing is said of a deletion from a record that is not the person's own, nor from several.
func TestADeletionOfSomebodyElse(t *testing.T) {
	r := Record{State: userlifecyclev1alpha1.StateDeactivated, DeletionRequested: true}
	for _, refusal := range []string{RefusalRecordElsewhere, RefusalRecordOtherAccount, RefusalRecordNoAccount, RefusalSeveralObjects} {
		if got := DeletionOf(Match{Records: []Record{r}, Refusal: refusal}); got != nil {
			t.Errorf("%s: %+v", refusal, got)
		}
	}
	if DeletionOf(Match{}) != nil || DeletionOf(Match{Records: []Record{r, r}, Refusal: RefusalSeveralObjects}) != nil || DeletionOf(Match{Held: []Record{r}}) != nil {
		t.Error("something is said without the person's own record")
	}
	if DeletionOf(Match{Records: []Record{r}, Refusal: RefusalChangedMeanwhile}) == nil {
		t.Error("nothing is said while the record is being removed")
	}
}

// Every reason the controller has for holding a deletion back has a sentence. The reasons are read from the API's source: a new one
// without a sentence fails here.
func TestEveryReasonHasASentence(t *testing.T) {
	files, err := filepath.Glob("../../../apis/userlifecycle/v1alpha1/*.go")
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{"CodeDeletionPaused": CodeDeletionPaused}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range v.Names {
				if !strings.HasPrefix(id.Name, "ReasonDeletion") {
					continue
				}
				if i >= len(v.Values) {
					t.Fatalf("%s has no value of its own", id.Name)
				}
				l, ok := v.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s is not a literal", id.Name)
				}
				if reasons[id.Name], err = strconv.Unquote(l.Value); err != nil {
					t.Fatal(err)
				}
			}
			return true
		})
	}
	if reasons["ReasonDeletionNoAuditPlane"] != userlifecyclev1alpha1.ReasonDeletionNoAuditPlane || len(reasons) < 16 {
		t.Fatalf("INVALID: the reasons were not read: %v", reasons)
	}
	for name, reason := range reasons {
		if deletionCodeTexts[reason] == "" {
			t.Errorf("%s (%s) has none", name, reason)
		}
	}
}
