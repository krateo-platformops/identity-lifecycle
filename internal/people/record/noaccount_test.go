package record

import (
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

const noAccountRealm = "people"

func aboutNobody(change func(*userlifecyclev1alpha1.UserLifecycle)) Record {
	hook := &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com", Realm: noAccountRealm}
	o := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "older", UID: "uid-1", Generation: 1},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: "Jo.Example", State: userlifecyclev1alpha1.StateDeactivated, IdentityProvider: hook},
	}
	o.Status.DeactivatedAt = at(-time.Hour)
	change(o)
	return Kube{IdentityProvider: hook.DeepCopy()}.fromObject(o)
}

func note(o *userlifecyclev1alpha1.UserLifecycle) {
	o.Status.AccountNotFound = &userlifecyclev1alpha1.AccountNotFoundStatus{Username: "Jo.Example", Realm: noAccountRealm, At: *at(-time.Hour)}
}

func names(reason commonv1.ConditionReason) func(*userlifecyclev1alpha1.UserLifecycle) {
	return func(o *userlifecyclev1alpha1.UserLifecycle) {
		o.Status.Conditions = append(o.Status.Conditions, cond(userlifecyclev1alpha1.TypeNamesChecked, false, string(reason), -time.Hour))
	}
}

func all(fs ...func(*userlifecyclev1alpha1.UserLifecycle)) func(*userlifecyclev1alpha1.UserLifecycle) {
	return func(o *userlifecyclev1alpha1.UserLifecycle) {
		for _, f := range fs {
			f(o)
		}
	}
}

func signedOut(o *userlifecyclev1alpha1.UserLifecycle) { o.Status.SessionsLoggedOutAt = at(-time.Hour) }

// done is a finished removal: the last pass was before the account came into being.
func done(o *userlifecyclev1alpha1.UserLifecycle) {
	o.Status.GrantsRemovedObservedGeneration, o.Status.AccessEndsBy = 1, at(-time.Minute)
	o.Status.Conditions = append(o.Status.Conditions, cond(userlifecyclev1alpha1.TypeGrantsRemoved, true, "NothingLeft", -time.Hour))
}

// removalOff is a finished removal with the end of access switched off.
func removalOff(o *userlifecyclev1alpha1.UserLifecycle) {
	o.Status.Phase, o.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, at(-time.Minute)
}

func activeAgain(o *userlifecyclev1alpha1.UserLifecycle) {
	o.Spec.State, o.Status.Phase = userlifecyclev1alpha1.StateActive, userlifecyclev1alpha1.PhaseDeprovisioned
}

func removed(o *userlifecyclev1alpha1.UserLifecycle) { o.DeletionTimestamp = at(-time.Second) }

// A record made when there was no account says nothing of an account that has the name now, however far the record is.
func TestARecordOlderThanTheAccount(t *testing.T) {
	for name, change := range map[string]func(*userlifecyclev1alpha1.UserLifecycle){
		"the note alone":                   note,
		"finished":                         all(note, done),
		"finished, the end of access off":  all(note, removalOff),
		"the controller has seen it":       all(note, names(userlifecyclev1alpha1.ReasonAccountChanged)),
		"Active, before the next pass":     all(note, activeAgain),
		"being removed":                    all(note, removed),
		"no note: not found":               all(names(userlifecyclev1alpha1.ReasonAccountNotFound), done),
		"no note: another account":         names(userlifecyclev1alpha1.ReasonAccountChanged),
		"no note: not asked, signed out":   all(names(userlifecyclev1alpha1.ReasonNamesNotAsked), signedOut),
		"no note: unknown whose, sent out": all(names(userlifecyclev1alpha1.ReasonOwnerUnknown), signedOut),
	} {
		r := aboutNobody(change)
		m := Of([]Record{r}, "jo.example", "id-new")
		if _, ok := m.Own(); ok || m.Refusal != RefusalRecordNoAccount {
			t.Errorf("%s: %q", name, refs(m))
		}
		for _, account := range []Account{AccountEnabled, AccountDisabled} {
			v := StateOf(m, true, account, now)
			if v.State != StateNeedsAPerson || v.Change == nil || v.Change.Code != CodeRecordWithoutAccount || !v.Change.NeedsPerson ||
				v.Change.Running || v.Change.Text == v.Change.Code || v.Change.EndsAtLatest != nil || v.Change.RightsGoneAt != nil {
				t.Errorf("%s, account %d: %q %+v", name, account, v.State, v.Change)
			}
		}
		// With no account of the name there is nothing it could be mistaken for.
		if m := Of([]Record{r}, "jo.example", ""); m.Refusal == RefusalRecordNoAccount {
			t.Errorf("%s: refused without an account", name)
		}
	}
}

// What looks near to it is a record like any other.
func TestARecordOfTheAccount(t *testing.T) {
	for name, change := range map[string]func(*userlifecyclev1alpha1.UserLifecycle){
		"nothing written yet": func(*userlifecyclev1alpha1.UserLifecycle) {},
		"the username was right later": func(o *userlifecyclev1alpha1.UserLifecycle) {
			note(o)
			o.Status.AccountNotFound.Username = "jo.exampel"
		},
		"another realm":        func(o *userlifecyclev1alpha1.UserLifecycle) { note(o); o.Status.AccountNotFound.Realm = "other" },
		"the account is noted": func(o *userlifecyclev1alpha1.UserLifecycle) { note(o); o.Status.AccountID = "id-new" },
		"noted, and not found later": func(o *userlifecyclev1alpha1.UserLifecycle) {
			names(userlifecyclev1alpha1.ReasonAccountNotFound)(o)
			o.Status.AccountID = "id-new"
		},
		"the look failed":              names(userlifecyclev1alpha1.ReasonIdentityNotChecked),
		"not asked, nobody signed out": names(userlifecyclev1alpha1.ReasonNamesNotAsked),
		"no deactivation in progress": func(o *userlifecyclev1alpha1.UserLifecycle) {
			names(userlifecyclev1alpha1.ReasonAccountNotFound)(o)
			o.Status.DeactivatedAt = nil
		},
		// The note of an earlier username counts before old conditions do.
		"corrected username, old condition": func(o *userlifecyclev1alpha1.UserLifecycle) {
			note(o)
			o.Status.AccountNotFound.Username = "jo.exampel"
			names(userlifecyclev1alpha1.ReasonAccountNotFound)(o)
		},
	} {
		if _, ok := Of([]Record{aboutNobody(change)}, "jo.example", "id-new").Own(); !ok {
			t.Errorf("%s: not the person's own", name)
		}
	}
}
