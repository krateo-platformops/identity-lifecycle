package record

import (
	"context"
	"errors"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/krateo-platformops/identity-lifecycle/apis"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

var now = time.Date(2026, 1, 5, 10, 20, 0, 0, time.UTC)

func at(d time.Duration) *metav1.Time { t := metav1.NewTime(now.Add(d)); return &t }

func cond(t commonv1.ConditionType, ok bool, reason string, since time.Duration) commonv1.Condition {
	s := metav1.ConditionFalse
	if ok {
		s = metav1.ConditionTrue
	}
	return commonv1.Condition{Type: t, Status: s, Reason: commonv1.ConditionReason(reason), LastTransitionTime: *at(since)}
}

func ended(endsBy *metav1.Time, conds ...commonv1.Condition) Record {
	r := Record{State: userlifecyclev1alpha1.StateDeactivated, Generation: 2}
	r.Status.GrantsRemovedObservedGeneration = 2
	r.Status.DeactivatedAt, r.Status.AccessEndsBy = at(-20*time.Minute), endsBy
	r.Status.Conditions = conds
	return r
}

func TestStateOf(t *testing.T) {
	gone := cond(userlifecyclev1alpha1.TypeGrantsRemoved, true, "NothingLeft", -9*time.Minute)
	working := cond(userlifecyclev1alpha1.TypeGrantsRemoved, false, "Working", -time.Minute)
	stuck := cond(userlifecyclev1alpha1.TypeGrantsRemoved, false, "Working", -2*time.Hour)
	shared := cond(userlifecyclev1alpha1.TypeGrantsRemoved, false, "SharedBindings", -time.Minute)
	old := ended(at(time.Hour), gone)
	old.Generation = 3
	deprovisioned := Record{State: userlifecyclev1alpha1.StateDeactivated}
	deprovisioned.ChangedAt = now.Add(-2 * time.Minute)
	deprovisioned.Status.Phase, deprovisioned.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, at(-time.Minute)
	returning := Record{State: userlifecyclev1alpha1.StateActive}
	returning.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	noRecord := Record{State: userlifecyclev1alpha1.StateActive}
	noRecord.Status.Phase = userlifecyclev1alpha1.PhaseActive
	noRecord.Status.Conditions = []commonv1.Condition{cond(userlifecyclev1alpha1.TypeAccountEnabled, false, "NoDisableRecord", 0)}
	back := Record{State: userlifecyclev1alpha1.StateActive}
	back.Status.Phase = userlifecyclev1alpha1.PhaseActive
	back.Status.Conditions = []commonv1.Condition{cond(userlifecyclev1alpha1.TypeAccountEnabled, true, "Enabled", 0)}

	for _, c := range []struct {
		name    string
		recs    []Record
		read    bool
		account Account
		state   string
		code    string
	}{
		{"no record, enabled", nil, true, AccountEnabled, StateActive, ""},
		{"no record, disabled is never active", nil, true, AccountDisabled, StateBlockedElsewhere, ""},
		{"no record, account not read", nil, true, AccountUnknown, StateUnknown, ""},
		{"records not read", nil, false, AccountEnabled, StateUnknown, ""},
		{"two records", []Record{{}, {}}, true, AccountEnabled, StateSeveralObjects, ""},
		{"removing", []Record{ended(nil, working)}, true, AccountDisabled, StateEnding, "Working"},
		{"grants gone, sessions running out", []Record{ended(at(time.Hour), gone)}, true, AccountDisabled, StateEnding, CodeSessionsRunningOut},
		{"grants gone and the time passed", []Record{ended(at(-time.Second), gone)}, true, AccountDisabled, StateEnded, ""},
		{"grants gone, no time", []Record{ended(nil, gone)}, true, AccountDisabled, StateEndedTimeUnknown, ""},
		{"no such condition, deprovisioned", []Record{deprovisioned}, true, AccountDisabled, StateEndedTimeUnknown, ""},
		{"True of an older generation is not done", []Record{old}, true, AccountDisabled, StateEnding, "Working"},
		{"working for hours", []Record{ended(nil, stuck)}, true, AccountDisabled, StateNeedsAPerson, "Working"},
		{"shared bindings", []Record{ended(nil, shared)}, true, AccountDisabled, StateNeedsAPerson, "SharedBindings"},
		{"account not read keeps the change", []Record{ended(at(time.Hour), gone)}, true, AccountUnknown, StateUnknown, CodeSessionsRunningOut},
		{"returning", []Record{returning}, true, AccountDisabled, StateReturning, "Working"},
		{"returned", []Record{back}, true, AccountEnabled, StateReturned, ""},
		{"left disabled", []Record{noRecord}, true, AccountDisabled, StateBlockedElsewhere, "NoDisableRecord"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := Match{Records: c.recs}
			if len(c.recs) > 1 {
				m.Refusal = RefusalSeveralObjects
			}
			v := StateOf(m, c.read, c.account, now)
			code := ""
			if v.Change != nil {
				code = v.Change.Code
				if v.Change.Text == "" {
					t.Errorf("a change without a sentence: %q", code)
				}
			}
			if v.State != c.state || code != c.code || v.Text == "" {
				t.Fatalf("got %q %q %q, want %q %q", v.State, code, v.Text, c.state, c.code)
			}
		})
	}
}

func TestName(t *testing.T) {
	a, b := Name("jo.example"), Name("joexample")
	if a == b {
		t.Fatalf("two usernames with one platform form share the name %q", a)
	}
	if Name("Jo.Example") != a {
		t.Fatalf("the name depends on the case")
	}
}

func refs(m Match) (out string) {
	for _, r := range m.Records {
		out += r.Name
	}
	return out + " " + m.Refusal
}

func TestOf(t *testing.T) {
	unsettled := Record{Name: "u", Username: "another"}
	unsettled.Status.PlatformUsernames = []string{"joexample"}
	all := []Record{{Name: "a", Username: "Jo.Example"}, {Name: "b", Username: "joexample"}, unsettled}
	for u, want := range map[string]string{"jo.example": "a ", "joexample": "b ", "nobody": " "} {
		if got := refs(Of(all, u, "")); got != want {
			t.Errorf("%s: %q, want %q", u, got, want)
		}
	}
}

// One account is called "jo-example", another "jo.example", and the record of the second has the platform name
// "jo-example". Whoever asks about the first must not get that record to change.
func TestOfPlatformNameAloneIsNeverOwn(t *testing.T) {
	b := Record{Name: "b", Username: "jo.example"}
	b.Status.PlatformUsernames, b.Status.PlatformUsernamesDeterminedAt = []string{"jo-example"}, at(0)
	m := Of([]Record{b}, "jo-example", "id-a")
	if _, ok := m.Own(); ok || m.Refusal != RefusalSeveralObjects {
		t.Fatalf("the record of another account may be changed: %q", refs(m))
	}
	if v := StateOf(m, true, AccountEnabled, now); v.State != StateSeveralObjects {
		t.Fatalf("shown as %q", v.State)
	}
	if _, ok := Of([]Record{b}, "jo.example", "id-b").Own(); !ok {
		t.Fatal("its own person cannot change it")
	}
}

func TestOfByAccount(t *testing.T) {
	r := ended(at(-time.Second), cond(userlifecyclev1alpha1.TypeGrantsRemoved, true, "NothingLeft", -9*time.Minute))
	r.Name, r.Username, r.Status.AccountID = "a", "jo.example", "id-old"
	m := Of([]Record{r}, "jo.example", "id-new")
	if _, ok := m.Own(); ok || m.Refusal != RefusalRecordOtherAccount {
		t.Fatalf("made again under the same name: %q", refs(m))
	}
	if v := StateOf(m, true, AccountEnabled, now); v.State != StateNeedsAPerson || v.Change.Code != CodeRecordOfAnotherAccount {
		t.Fatalf("shown as %q", v.State)
	}
	if _, ok := Of([]Record{r}, "jo.example", "id-old").Own(); !ok {
		t.Fatal("the same account cannot change it")
	}
	// Renamed: the record acts on the old name.
	m = Of([]Record{r}, "jo.renamed", "id-old")
	if _, ok := m.Own(); ok || m.Refusal != RefusalSeveralObjects {
		t.Fatalf("a record under another username: %q", refs(m))
	}
}

func TestRecordOfAnotherDirectory(t *testing.T) {
	ctx := context.Background()
	ours := &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com", Realm: "people"}
	object := func(name string, p userlifecyclev1alpha1.IdentityProviderHook) *userlifecyclev1alpha1.UserLifecycle {
		return &userlifecyclev1alpha1.UserLifecycle{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: name, State: userlifecyclev1alpha1.StateDeactivated, IdentityProvider: &p},
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
		object("address", userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://other.example.com", Realm: "people"}),
		object("realm", userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com", Realm: "other"}),
		object("same", userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com/", Realm: "people"}),
	).Build()
	k := Kube{Client: c, IdentityProvider: ours, Now: func() time.Time { return now }}
	all, err := k.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"address", "realm"} {
		m := Of(all, name, "")
		if _, ok := m.Own(); ok || m.Refusal != RefusalRecordElsewhere {
			t.Errorf("%s: %q", name, refs(m))
		}
		if v := StateOf(m, true, AccountEnabled, now); v.State != StateNeedsAPerson || v.Change.Code != CodeRecordElsewhere {
			t.Errorf("%s: shown as %q", name, v.State)
		}
		if _, err := k.SetState(ctx, m.Records[0], userlifecyclev1alpha1.StateActive, "bo"); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: written: %v", name, err)
		}
	}
	if _, ok := Of(all, "same", "").Own(); !ok {
		t.Error("a trailing slash made it another directory")
	}
}

func TestFinishedButTheAccountIsEnabled(t *testing.T) {
	gone := cond(userlifecyclev1alpha1.TypeGrantsRemoved, true, "NothingLeft", -9*time.Minute)
	off := Record{State: userlifecyclev1alpha1.StateDeactivated}
	off.ChangedAt = now.Add(-2 * time.Minute)
	off.Status.Phase, off.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, at(-time.Minute)
	for name, r := range map[string]Record{
		"time passed": ended(at(-time.Second), gone), "time running": ended(at(time.Hour), gone),
		"no time": ended(nil, gone), "no condition": off,
	} {
		v := StateOf(Match{Records: []Record{r}}, true, AccountEnabled, now)
		if v.State != StateNeedsAPerson || v.Change == nil || v.Change.Code != CodeAccountEnabledElsewhere {
			t.Errorf("%s: %q", name, v.State)
		}
	}
}

func TestReturnOfAnAccountThatIsGone(t *testing.T) {
	for _, phase := range []string{userlifecyclev1alpha1.PhaseActive, userlifecyclev1alpha1.PhaseDeprovisioning} {
		r := Record{State: userlifecyclev1alpha1.StateActive}
		r.Status.Phase = phase
		if v := StateOf(Match{Records: []Record{r}}, true, AccountGone, now); v.State != StateNeedsAPerson {
			t.Errorf("phase %s: %q", phase, v.State)
		}
	}
}

// A status of an earlier deactivation: its times, its sign-out and its reasons are not shown for the new request.
func TestStatusOfAnEarlierGeneration(t *testing.T) {
	r := ended(at(time.Hour), cond(userlifecyclev1alpha1.TypeGrantsRemoved, true, "NothingLeft", -3*time.Hour),
		cond(commonv1.TypeReady, false, "WaitingForDependents", -3*time.Hour))
	r.Generation, r.ChangedAt = 3, now.Add(-time.Minute)
	r.Status.SessionsRevocation = userlifecyclev1alpha1.SessionsRevocationSkipped
	r.Status.Phase, r.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, at(-3*time.Hour)
	check := func(r Record) {
		t.Helper()
		v := StateOf(Match{Records: []Record{r}}, true, AccountDisabled, now)
		if v.State != StateEnding || v.Change == nil || v.Change.Code != CodeWorking {
			t.Fatalf("got %q %+v", v.State, v.Change)
		}
		if c := v.Change; c.EndsAtLatest != nil || c.RightsGoneAt != nil || c.AskedAt == nil || !c.AskedAt.Equal(r.ChangedAt) {
			t.Fatalf("times of an earlier generation: %+v", c)
		}
	}
	check(r)
	// The return was seen but the marks are not off yet: the condition is gone, the phase stayed.
	r.Status.Conditions, r.Status.DeprovisionedAt = nil, nil
	check(r)
}

// object is a Deactivated record as the API server has it, with the time it noted for the writer of spec.state.
func written(ago time.Duration, annotated *time.Duration, conds ...commonv1.Condition) Record {
	o := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "jo", Generation: 3, ManagedFields: []metav1.ManagedFieldsEntry{
			{Manager: "kubectl-patch", Time: at(-ago), FieldsV1: metav1.NewFieldsV1(`{"f:spec":{"f:state":{}}}`)},
			{Manager: "controller", Subresource: "status", Time: at(0), FieldsV1: metav1.NewFieldsV1(`{"f:status":{}}`)},
		}},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "jo.example", State: userlifecyclev1alpha1.StateDeactivated},
	}
	if annotated != nil {
		o.Annotations = map[string]string{RequestedAtAnnotation: now.Add(-*annotated).Format(time.RFC3339)}
	}
	o.Status.Conditions = conds
	return Kube{}.fromObject(o)
}

func stateAt(r Record, when time.Time) (string, string) {
	v := StateOf(Match{Records: []Record{r}}, true, AccountDisabled, when)
	if v.Change == nil {
		return v.State, ""
	}
	return v.State, v.Change.Code
}

// A record that never went through the service: no annotation. What the controller says of it is not thrown away, and it
// does not look like work for ever.
func TestRecordWrittenWithoutTheService(t *testing.T) {
	waiting := cond(commonv1.TypeReady, false, "WaitingForDependents", -20*time.Minute)
	if s, c := stateAt(written(30*time.Minute, nil, waiting), now); s != StateNeedsAPerson || c != "WaitingForDependents" {
		t.Errorf("a reason since the write: %q %q", s, c)
	}
	if s, _ := stateAt(written(time.Minute, nil), now); s != StateEnding {
		t.Errorf("just written: %q", s)
	}
	if s, c := stateAt(written(2*time.Hour, nil), now); s != StateNeedsAPerson || c != CodeWorking {
		t.Errorf("nothing for hours: %q %q", s, c)
	}
}

// The managedFields were cleared, or the object was restored without them: nothing says when the state was written. No
// old value may say "ended", and it may not look like work for ever.
func TestNothingSaysWhenItWasWritten(t *testing.T) {
	annotated := 5 * time.Hour
	with := func(conds ...commonv1.Condition) Record {
		r := written(time.Minute, &annotated, conds...)
		o := r
		o.ChangedAt = time.Time{}
		return o
	}
	waiting := cond(commonv1.TypeReady, false, "WaitingForDependents", -20*time.Minute)
	if s, c := stateAt(with(waiting), now); s != StateEnding || c != CodeWorking {
		t.Errorf("a young condition: %q %q", s, c)
	}
	if s, c := stateAt(with(waiting), now.Add(time.Hour)); s != StateNeedsAPerson || c != "WaitingForDependents" {
		t.Errorf("an hour later: %q %q", s, c)
	}
	if s, c := stateAt(with(), now); s != StateNeedsAPerson || c != CodeWorking {
		t.Errorf("no condition at all: %q %q", s, c)
	}
	old := with(cond(commonv1.TypeReady, true, "Available", -3*time.Hour))
	old.Status.Phase, old.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, at(-3*time.Hour)
	if s, _ := stateAt(old, now); s != StateNeedsAPerson {
		t.Errorf("an old end of access: %q", s)
	}
	if k := (Kube{}).fromObject(&userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{RequestedAtAnnotation: now.Format(time.RFC3339)}}}); !k.ChangedAt.IsZero() {
		t.Errorf("the annotation was taken for the time of the write: %v", k.ChangedAt)
	}
}

// The state changed by hand later: the annotation of an earlier request stays. A reason from before the change is not new.
func TestAnnotationOfAnEarlierRequest(t *testing.T) {
	annotated := 5 * time.Hour
	r := written(time.Minute, &annotated, cond(commonv1.TypeReady, false, "WaitingForDependents", -3*time.Hour))
	v := StateOf(Match{Records: []Record{r}}, true, AccountDisabled, now)
	if v.State != StateEnding || v.Change.Code != CodeWorking || v.Change.AskedAt == nil || !v.Change.AskedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("got %q %+v", v.State, v.Change)
	}
	// Still there when a pass had long enough: it counts.
	if s, c := stateAt(r, now.Add(2*time.Hour)); s != StateNeedsAPerson || c != "WaitingForDependents" {
		t.Errorf("later: %q %q", s, c)
	}
}

// A record that is being deleted is still listed: its person is not shown as active and nothing is written to it.
func TestRecordBeingDeleted(t *testing.T) {
	ctx := context.Background()
	o := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "jo", Finalizers: []string{"example.com/hold"}},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: "jo.example", State: userlifecyclev1alpha1.StateDeactivated},
	}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(o).Build()
	k := Kube{Client: c, Now: func() time.Time { return now }}
	before, err := k.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	all, err := k.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m := Of(all, "jo.example", "")
	if _, ok := m.Own(); ok || m.Refusal != RefusalChangedMeanwhile || len(m.Records) != 1 {
		t.Fatalf("%q", refs(m))
	}
	// Freshly deleted: the change goes on for a moment. Still there long after: somebody has to look.
	rec := m.Records[0]
	rec.ChangedAt, rec.DeletedAt = now.Add(-time.Minute), now
	v := StateOf(Match{Records: []Record{rec}, Refusal: m.Refusal}, true, AccountEnabled, now)
	if v.State != StateEnding || v.Change.Code != CodeRecordBeingDeleted || v.Change.NeedsPerson {
		t.Fatalf("shown as %q %+v", v.State, v.Change)
	}
	v = StateOf(Match{Records: []Record{rec}, Refusal: m.Refusal}, true, AccountEnabled, now.Add(waitingTooLong+time.Second))
	if v.State != StateNeedsAPerson || !v.Change.NeedsPerson || v.Change.Text == codeTexts[CodeRecordBeingDeleted] {
		t.Fatalf("long after: %q %+v", v.State, v.Change)
	}
	if _, err := k.SetState(ctx, m.Records[0], userlifecyclev1alpha1.StateActive, "bo"); !errors.Is(err, ErrChanged) {
		t.Fatalf("written: %v", err)
	}
	// Deleted between the read and the write.
	if _, err := k.SetState(ctx, before[0], userlifecyclev1alpha1.StateActive, "bo"); !errors.Is(err, ErrChanged) {
		t.Fatalf("written after the delete: %v", err)
	}
}

func scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := apis.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCreateAndSetState(t *testing.T) {
	ctx := context.Background()
	hook := &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com"}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	k := Kube{Client: c, IdentityProvider: hook, Now: func() time.Time { return now }}

	r, err := k.Create(ctx, "jo.example", "ada")
	if err != nil {
		t.Fatal(err)
	}
	if r.State != userlifecyclev1alpha1.StateDeactivated || !r.HasProvider || r.RequestedBy != "ada" || !r.RequestedAt.Equal(now) {
		t.Fatalf("created %+v", r)
	}
	if _, err := k.Create(ctx, "jo.example", "ada"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a second create: %v", err)
	}

	// The controller writes in between: the same spec, so the write is repeated.
	o := &userlifecyclev1alpha1.UserLifecycle{}
	if err := c.Get(ctx, types.NamespacedName{Name: r.Name}, o); err != nil {
		t.Fatal(err)
	}
	o.Annotations["example.com/other"] = "x"
	if err := c.Update(ctx, o); err != nil {
		t.Fatal(err)
	}
	got, err := k.SetState(ctx, r, userlifecyclev1alpha1.StateActive, "bo")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != userlifecyclev1alpha1.StateActive || got.RequestedBy != "bo" {
		t.Fatalf("written %+v", got)
	}

	// Another generation: nothing is written.
	stale := got
	stale.ResourceVersion, stale.Generation = "1", got.Generation+1
	if _, err := k.SetState(ctx, stale, userlifecyclev1alpha1.StateDeactivated, "bo"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a changed spec: %v", err)
	}
}

func TestListRefusesAPartialAnswer(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, w client.WithWatch, l client.ObjectList, o ...client.ListOption) error {
			l.SetContinue("more")
			return nil
		},
	}).Build()
	if _, err := (Kube{Client: c}).List(context.Background()); err == nil {
		t.Fatal("a cut list was taken for the whole")
	}
}

// The earliest time is shown only before the fact and only while it is ahead.
func TestRightsGoneEarliest(t *testing.T) {
	r := ended(at(time.Hour), cond(userlifecyclev1alpha1.TypeGrantsRemoved, false, "Working", -time.Minute))
	r.Status.GrantsRemovedNotBefore = at(5 * time.Minute)
	of := func(r Record) *time.Time {
		return StateOf(Match{Records: []Record{r}}, true, AccountDisabled, now).Change.RightsGoneEarliest
	}
	if got := of(r); got == nil || !got.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("earliest %v", got)
	}
	r.Status.GrantsRemovedNotBefore = at(-time.Minute)
	if got := of(r); got != nil {
		t.Fatalf("a time that passed: %v", got)
	}
	r.Status.GrantsRemovedNotBefore, r.Generation = at(5*time.Minute), 3
	if got := of(r); got != nil {
		t.Fatalf("of an earlier generation: %v", got)
	}
}
