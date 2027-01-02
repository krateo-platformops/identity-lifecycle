package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"golang.org/x/time/rate"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	"github.com/krateo-platformops/plumbing/ptr"
	"github.com/krateo-platformops/plumbing/usernames"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// A person can have two names. authn does not issue the identity provider's username as it is: it rewrites it
// (usernames.Normalize: "Alice.Smith" becomes "alicesmith"), and only the first of two people whose names become the same gets
// it. Bindings carry the platform's name, the account carries the provider's. The platform's name is therefore calculated only
// as a question to authn, and used only when authn confirms that it belongs to exactly this account (issuer and id).

// A nameChecker is authn's answer to "who holds this username" (authn.Client).
type nameChecker interface {
	Check(ctx context.Context, username string, claimant *authn.Claimant) (authn.Verdict, authn.Write, error)
}

// personNames is what is known of the names a person has on the platform.
type personNames struct {
	search   []string // the names whose grants are this person's: looked for and deleted
	identity []string // names under which only identity resources are looked for and deleted, never bindings
	suspects []string // names of which it cannot be told whose they are: grants that carry one are counted and named, never deleted
	why      string   // why it cannot be told
	ok       bool     // false: nothing may be reported as done
	err      error    // the provider did not say whose account the username is: nothing may be written to it
	reason   commonv1.ConditionReason
	message  string
	// notAsked: authn is not asked at all, so it says nothing of who holds any name.
	notAsked bool
	// holders: whose authn said each name is, at the pass that determined the names (none in a settled pass).
	holders map[string]holder
	// determined: authn answered for this account; platform is then the full result (possibly none).
	determined bool
	platform   []string
	// answeredAt: when authn gave the oldest answer these names are made of (zero: not asked).
	answeredAt time.Time
	// confirmed: the names this pass confirmed before it ended without determining them. noted: what status.notedUsernames becomes (nil:
	// it is not touched).
	confirmed, noted []string
	// earlier: the names among these that authn holds for an earlier account of the username, with its id.
	earlier map[string]string
	// over: names that could not be noted (too long, or the list is full): no mark is set under them.
	over []string
	// others: names another account has at the provider, which was not ended here. What authn holds for this person stays blocked and marked,
	// and no namespace that carries one gets a mark any more: it may be that account's.
	others []string
	// changed: the username leads to another account than the one this deactivation is about. Nothing at all is done then.
	changed bool
	// unanswered: the identity provider or authn gave no answer, so this pass says nothing new of whose a name is, beyond holders.
	unanswered bool
}

// namesAskAgain is how long a settled answer is used: authn writes a record for every question, so a person who is long gone is not
// asked about at every poll. Before anything is deleted authn is always asked.
const namesAskAgain = 24 * time.Hour

// namesAskedFor is how long after the de-provisioning a settled person is still asked about, once a day. Afterwards only a grant that is
// there again leads to a question.
const namesAskedFor = 30 * 24 * time.Hour

// answersKept is how long an answer of authn is used while a deactivation is not finished, for the same reason. An error is no answer.
const answersKept = time.Hour

// windowAnswerKept is how long an answer is used inside the window after the account was disabled (signInWindow): a sign-in that was in
// progress can still finish and give the person a name, so the question is asked again, but not at every pass: authn writes a record
// for each question, so the same question is put about every second pass.
const windowAnswerKept = 30 * time.Second

// nameAnswers are authn's answers of the last hour, per UserLifecycle; they are gone after a restart. A nil *nameAnswers remembers nothing.
type nameAnswers struct {
	mu sync.Mutex
	of map[types.UID]map[nameQuestion]nameAnswer
	// limit is the one limit on the questions that the window asks, for all people together; nil: none. limited are the people whose
	// last question could not be asked because it was reached: they come back soon.
	limit   *rate.Limiter
	limited map[types.UID]bool
}

// Every question about a free name makes authn read all the bindings of the cluster, and the window asks about every person who has
// just left: about one question a second for everybody together, with a small burst, so that many people leaving at once do not flood it.
const (
	askRate  = rate.Limit(1)
	askBurst = 5
	// limitedRetry is when a person whose mandatory question could not be asked is looked at again.
	limitedRetry = 15 * time.Second
)

func newNameAnswers() *nameAnswers {
	return &nameAnswers{limit: rate.NewLimiter(askRate, askBurst)}
}

// errAskedTooOften: the limit on the questions to authn is reached; nothing is lost, the question is asked at a later pass.
var errAskedTooOften error = errortext.New("authn is asked about many people at once: the question is asked again in a few seconds")

// room takes one question out of the limit; it is true when there is none (or no limit).
func (a *nameAnswers) room(now time.Time) bool {
	return a == nil || a.limit == nil || a.limit.AllowN(now, 1)
}

func (a *nameAnswers) setLimited(uid types.UID, v bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !v {
		delete(a.limited, uid)
		return
	}
	if a.limited == nil {
		a.limited = map[types.UID]bool{}
	}
	a.limited[uid] = true
}

// wasLimited: the last mandatory question of this person could not be asked for want of room.
func (a *nameAnswers) wasLimited(uid types.UID) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limited[uid]
}

type unlimitedKey struct{}

// withoutLimit marks a question that is asked right before something is deleted: it is always asked, never held back.
func withoutLimit(ctx context.Context) context.Context {
	return context.WithValue(ctx, unlimitedKey{}, true)
}

type anewKey struct{}

// askedAnew marks a question for which no remembered answer is used. The remembered one stays: it is replaced by the new answer, and is
// still there when none comes.
func askedAnew(ctx context.Context) context.Context {
	return context.WithValue(ctx, anewKey{}, true)
}

// nameQuestion: another generation of the object, another account or another issuer is another question.
type nameQuestion struct {
	generation int64
	name       string
	claimant   authn.Claimant // zero: asked without one
}

type nameAnswer struct {
	verdict authn.Verdict
	at      time.Time
}

// getWithin finds an answer that is used for `kept` at most, and not at all when it was given before notBefore (zero: any time).
func (a *nameAnswers) getWithin(uid types.UID, q nameQuestion, now time.Time, kept time.Duration, notBefore time.Time) (authn.Verdict, bool) {
	v, _, ok := a.getWithinAt(uid, q, now, kept, notBefore)
	return v, ok
}

// getWithinAt is getWithin with the time at which authn gave the answer.
func (a *nameAnswers) getWithinAt(uid types.UID, q nameQuestion, now time.Time, kept time.Duration, notBefore time.Time) (authn.Verdict, time.Time, bool) {
	if a == nil {
		return authn.Verdict{}, time.Time{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	got, ok := a.of[uid][q]
	if !ok || now.Sub(got.at) >= kept || got.at.Before(notBefore) {
		return authn.Verdict{}, time.Time{}, false
	}
	return got.verdict, got.at, true
}

func (a *nameAnswers) put(uid types.UID, q nameQuestion, v authn.Verdict, now time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, answers := range a.of { // what is too old to be used is not kept
		maps.DeleteFunc(answers, func(_ nameQuestion, old nameAnswer) bool { return now.Sub(old.at) >= answersKept })
		if len(answers) == 0 {
			delete(a.of, id)
		}
	}
	if a.of == nil {
		a.of = map[types.UID]map[nameQuestion]nameAnswer{}
	}
	if a.of[uid] == nil {
		a.of[uid] = map[nameQuestion]nameAnswer{}
	}
	a.of[uid][q] = nameAnswer{verdict: v, at: now}
}

// forget makes the next question about this UserLifecycle go to authn.
func (a *nameAnswers) forget(uid types.UID) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.of, uid)
	delete(a.limited, uid)
}

// askAuthn asks who holds the name, unless authn answered the same question within the hour.
func (e *external) askAuthn(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, name string, claimant *authn.Claimant) (authn.Verdict, error) {
	v, _, err := e.askAuthnAt(ctx, cr, name, claimant)
	return v, err
}

// askAuthnAt is askAuthn with the time at which authn gave the answer: now for a question that was asked, the time of the remembered
// answer for one that was not.
func (e *external) askAuthnAt(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, name string, claimant *authn.Claimant) (authn.Verdict, time.Time, error) {
	q := nameQuestion{generation: cr.Generation, name: name}
	if claimant != nil {
		q.claimant = *claimant
	}
	now, kept, notBefore := e.clock(), answersKept, time.Time{}
	if e.endOn() {
		if end, ok := windowEnd(cr); ok {
			if now.Before(end) {
				kept = windowAnswerKept
			} else {
				notBefore = end // an answer from inside the window is not used after it: True follows from a question asked after it
			}
		}
	}
	if ctx.Value(anewKey{}) == nil {
		if v, at, ok := e.answers.getWithinAt(cr.UID, q, now, kept, notBefore); ok {
			return v, at, nil
		}
	}
	// The limit is for the questions of the window: inside it, and the first one after it.
	_, windowed := windowEnd(cr)
	if windowed && e.endOn() && ctx.Value(unlimitedKey{}) == nil && !e.answers.room(now) {
		if notBefore.IsZero() {
			// Inside the window: the answer there is is used, however old, and the question is asked at the next pass.
			if old, at, ok := e.answers.getWithinAt(cr.UID, q, now, answersKept, time.Time{}); ok {
				return old, at, nil
			}
		}
		// The first question after the window cannot be skipped: nothing is reported as done until it is asked.
		e.answers.setLimited(cr.UID, true)
		return authn.Verdict{}, time.Time{}, errAskedTooOften
	}
	e.answers.setLimited(cr.UID, false)
	v, _, err := e.names.Check(ctx, name, claimant)
	answered := e.clock()
	if err == nil && v.Reason != authn.ReasonUnknown {
		e.answers.put(cr.UID, q, v, answered)
	}
	return v, answered, err
}

// settledNames is the last answer of a person whose de-provisioning is complete, while it is recent.
func settledNames(cr *userlifecyclev1alpha1.UserLifecycle, now time.Time) (personNames, bool) {
	at := cr.Status.PlatformUsernamesDeterminedAt
	done := cr.Status.DeprovisionedAt
	if at == nil || done == nil || (now.Sub(at.Time) >= namesAskAgain && now.Sub(done.Time) < namesAskedFor) ||
		cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Status != metav1.ConditionTrue {
		return personNames{}, false
	}
	search := slices.Clone(cr.Status.PlatformUsernames)
	if !slices.Contains(cr.Status.IdentityResourceUsernames, cr.Spec.Username) {
		search = append(search, cr.Spec.Username)
	}
	slices.Sort(search)
	return personNames{search: slices.Compact(search), identity: cr.Status.IdentityResourceUsernames, ok: true, determined: true, platform: cr.Status.PlatformUsernames}, true
}

const notDone = "; nothing is reported as done until this is settled"

// platformNames finds the names under which the person has grants (see confirmedNames) and the usernames to note for the person: the ones
// noted before, the ones the status holds from an older release, and every name confirmed at this pass, also one confirmed in a pass that
// did not end with a determination. When the list is full the names that do not fit are said, and nothing is reported as done.
func (e *external) platformNames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) personNames {
	n := e.confirmedNames(ctx, cr)
	n.others = e.othersNames(cr)
	// One place through which every name goes, in this order: the names noted, the names an older release left in platformUsernames, the
	// names of this pass. A name is taken only if it fits in number and in length; a name that is noted is never dropped for another.
	var all, over []string
	take := func(list []string) {
		for _, name := range unionOfNames(list) {
			switch {
			case slices.Contains(all, name):
			case len(name) > maxNotedUsernameLength:
				over = append(over, name)
			case len(all) >= maxNotedUsernames:
				over = append(over, name)
			default:
				all = append(all, name)
			}
		}
	}
	take(cr.Status.NotedUsernames)
	take(cr.Status.PlatformUsernames)
	take(n.platform)
	take(n.confirmed)
	over = unionOfNames(over)
	all = unionOfNames(all)
	if len(over) > 0 {
		n.over = over
		n.ok, n.reason = false, userlifecyclev1alpha1.ReasonIdentityNotChecked
		n.message += fmt.Sprintf("; %s could not be noted (a username noted is at most %d characters, and at most %d are noted): no mark is set under it, the grants under it are deleted all the same%s", quotedFew(over), maxNotedUsernameLength, maxNotedUsernames, notDone)
	}
	if len(all) > 0 {
		n.noted = all
	}
	return n
}

// confirmedNames finds the names under which the person has grants. Without an identity-provider hook, or without authn's check,
// it is spec.username, as it always was.
func (e *external) confirmedNames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (res personNames) {
	username := cr.Spec.Username
	asIs := personNames{search: []string{username}, ok: true, notAsked: true, reason: userlifecyclev1alpha1.ReasonNamesNotAsked,
		message: fmt.Sprintf("grants are looked for under %q only: authn is not asked which username the person has on the platform", username)}
	if cr.Spec.IdentityProvider == nil {
		return asIs
	}
	acc, err := e.gw.Account(ctx, username)
	left := err == nil && e.leftAsItIs(cr, acc)
	theirs := e.givenUp(cr, acc)
	const otherHasIt = "and another account has the username"
	switch {
	case errors.Is(err, idp.ErrNoAccounts):
		return asIs
	case err != nil:
		return unasked(username, err)
	case !acc.Found && cr.Status.AccountID == "":
		e.noteAccountNotFound(cr)
		return e.namesWithoutAccount(ctx, cr, asIs)
	case left && cr.Status.AccountID == "":
		return personNames{ok: true, determined: true, suspects: []string{username}, why: otherHasIt, reason: userlifecyclev1alpha1.ReasonNamesConfirmed,
			message: "no account of this person was found, and the one that has the username now is disabled by another UserLifecycle"}
	case accountNotFound(cr):
		if text, ok := e.newcomerText(cr); ok {
			return personNames{changed: true, reason: userlifecyclev1alpha1.ReasonAccountChanged, message: text}
		}
		return personNames{changed: true, reason: userlifecyclev1alpha1.ReasonAccountChanged,
			message: fmt.Sprintf("the identity provider had no account %q when this deactivation looked for it first (status.accountNotFound), and has one now: neither that account nor any grant is touched. If the new account is meant, make a new UserLifecycle for it%s", username, notDone)}
	case !left && theirs == nil && acc.Found && cr.Status.AccountID != "" && acc.ID != cr.Status.AccountID:
		if text, ok := e.newcomerText(cr); ok {
			return personNames{changed: true, reason: userlifecyclev1alpha1.ReasonAccountChanged, message: text}
		}
		return personNames{changed: true, reason: userlifecyclev1alpha1.ReasonAccountChanged,
			message: fmt.Sprintf("the username %q belongs to another account now than when this deactivation began: neither that account nor any grant is touched. The account it began with is disabled if it still exists. If the new account is meant, make a new UserLifecycle for it%s", username, notDone)}
	case left || theirs != nil || !acc.Found:
		// Nobody has the username any more, or an account that is disabled already or not this deactivation's: the noted one was renamed, or it is gone.
		if acc, err = idp.Pinned(e.gw, cr.Status.AccountID).Account(ctx, username); err != nil {
			return unasked(username, err)
		}
	}
	if acc.Found {
		cr.Status.AccountID, cr.Status.AccountNotFound, cr.Status.AccountUsername = acc.ID, nil, acc.Username
	}
	switch {
	case e.names == nil && left:
		asIs.search, asIs.suspects, asIs.why = nil, []string{username}, otherHasIt // whose a grant is, cannot be told
		return asIs
	case e.names == nil && theirs != nil:
		asIs.search = nil
		if openSinceTheChange(cr) {
			asIs.suspects, asIs.why = []string{username}, otherHasIt
		}
		return asIs
	case e.names == nil:
		return asIs
	case acc.Issuer == "":
		return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
			message: "the issuer of the identity provider's tokens could not be read, or its discovery document names another one: authn is not asked" + notDone}
	}

	// The account may be gone: what the person holds on the platform is under the id all the same.
	claimant := &authn.Claimant{Strategy: "oidc", Issuer: acc.Issuer, Subject: cr.Status.AccountID}
	out := personNames{ok: true, determined: true, reason: userlifecyclev1alpha1.ReasonNamesConfirmed}
	defer func() {
		if !res.determined {
			res.confirmed = slices.Clone(out.platform) // a name confirmed before the pass ended is noted all the same
			res.holders, res.earlier = out.holders, out.earlier
		}
	}()
	var said []string
	platform := usernames.Normalize(username)
	candidates := []string{username, platform}
	untold := theirs != nil && openSinceTheChange(cr)
	if left && e.newcomer.by == "" {
		theirs, untold = candidates, true // nobody ended the access of that account here: a grant may be waiting for it
	}
	if acc.Found && acc.Username != "" {
		candidates = append(candidates, acc.Username, usernames.Normalize(acc.Username)) // renamed since: a later sign-in used this one
	}
	for i, name := range candidates {
		if slices.Contains(candidates[:i], name) {
			continue
		}
		if name == "" {
			said = append(said, fmt.Sprintf("%q leaves no username on the platform", username))
			continue
		}
		v, vat, err := e.askAuthnAt(ctx, cr, name, claimant)
		if err != nil {
			return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
				message: fmt.Sprintf("authn did not say who holds the username %q: %v%s", name, err, notDone)}
		}
		out.answeredAt = olderOf(out.answeredAt, vat)
		if out.holders == nil {
			out.holders = map[string]holder{}
		}
		who, earlier, err := e.holderFor(ctx, cr, name, acc.Issuer, v)
		if err != nil {
			return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
				message: fmt.Sprintf("authn did not say who holds the username %q: %v%s", name, err, notDone)}
		}
		out.holders[name] = who
		if earlier != "" {
			if out.earlier == nil {
				out.earlier = map[string]string{}
			}
			out.earlier[name] = earlier
		}
		if slices.Contains(theirs, name) && v.Reason != authn.ReasonUnknown {
			if who == holderPerson {
				out.platform = append(out.platform, name) // at authn it stays this person's: blocked and marked as before
			}
			if untold {
				out.suspects, out.why = append(out.suspects, name), otherHasIt
			}
			said = append(said, fmt.Sprintf("another account has the username %q now: no grant under it is touched", name))
			continue
		}
		if short := usernames.Normalize(name); v.Reason == authn.ReasonNameHeldLegacy && short != name && short != "" {
			// A username that authn shortens is found when exact names are on: "held" then says that the shortened form is held, and
			// nothing about the name as it is spelled. If the shortened form is this person's, the spelled name is not a name of this
			// person on the platform (bindings under it are not theirs), but it is still the name at the identity provider, under
			// which identity resources are looked for. Any other answer for the shortened form leaves it unclear, as before.
			sv, svat, err := e.askAuthnAt(ctx, cr, short, claimant)
			if err != nil {
				return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
					message: fmt.Sprintf("authn did not say who holds the username %q: %v%s", short, err, notDone)}
			}
			out.answeredAt = olderOf(out.answeredAt, svat)
			shortOf, _, err := e.holderFor(ctx, cr, short, acc.Issuer, sv)
			if err != nil {
				return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
					message: fmt.Sprintf("authn did not say who holds the username %q: %v%s", short, err, notDone)}
			}
			if shortOf == holderPerson {
				out.identity = append(out.identity, name)
				said = append(said, fmt.Sprintf("%q is not this person's name on the platform: it is held under its shortened form %q", name, short))
				continue
			}
		}
		switch {
		case who == holderPerson:
			out.search, out.platform = append(out.search, name), append(out.platform, name)
			if earlier != "" {
				said = append(said, fmt.Sprintf("%q is held for an earlier account of this person", name))
				continue
			}
			said = append(said, fmt.Sprintf("%q is this person's", name))
		case who == holderAnother && name == platform:
			// The name authn would give this person. Any other spelling is somebody else's business if taken.
			return personNames{reason: userlifecyclev1alpha1.ReasonNameHeldByAnother,
				message: fmt.Sprintf("the username %q belongs to another identity on the platform (or the issuer %q is not the one people sign in with): nothing under it was touched%s", name, acc.Issuer, notDone)}
		case who == holderUnclear:
			return personNames{unanswered: v.Reason == authn.ReasonUnknown, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
				message: fmt.Sprintf("authn does not know whose the username %q is (%s)%s", name, v.Reason, notDone)}
		case who == holderRetired:
			said = append(said, fmt.Sprintf("%q is retired: nobody can sign in with it, so there is nothing to end under it", name))
		case who != holderNobody:
			said = append(said, fmt.Sprintf("%q is not this person's (%s)", name, v.Reason))
		case name == username && !left:
			// Nobody has signed in with it: a grant that carries exactly the name in spec.username is meant for this person.
			out.search = append(out.search, name)
			said = append(said, fmt.Sprintf("nobody has signed in as %q", name))
		default:
			out.suspects, out.why = append(out.suspects, name), "with which nobody has signed in yet: they may be meant for this person or for another one"
			said = append(said, fmt.Sprintf("nobody has signed in as %q", name))
		}
	}
	out.message = strings.Join(said, "; ")
	if !acc.Found {
		out.message = "the account does not exist any more; " + out.message
	} else if acc.Username != "" && acc.Username != username {
		out.message = fmt.Sprintf("the account is called %q by now; %s", acc.Username, out.message)
	}
	return out
}

// namesWithoutAccount: the provider has no such account and its id was never noted, so there is no identity to ask authn about. A grant
// under spec.username is this person's only if nobody has signed in with that name; otherwise it cannot be told whose it is.
func (e *external) namesWithoutAccount(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, out personNames) personNames {
	username := cr.Spec.Username
	if cr.Status.AccountDisabledAt == nil && cr.Status.DeprovisionedAt == nil {
		out.ok, out.reason = false, userlifecyclev1alpha1.ReasonAccountNotFound
		out.message = fmt.Sprintf("the identity provider has no account %q, so none was disabled: spec.username must be the username at the identity provider%s", username, notDone)
	}
	if e.names == nil {
		return out
	}
	out.notAsked = false
	if platform := usernames.Normalize(username); cr.Status.DeprovisionedAt == nil && platform != username && platform != "" {
		out.suspects = append(out.suspects, platform)
	}
	out.why = "and the account is gone, so it cannot be told whose they are"
	// authn writes a record for every question: it is asked only when there is something to delete or to mark.
	switch there, err := e.listGrants(ctx, cr, []string{username}); {
	case err != nil:
		return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
			message: fmt.Sprintf("the grants under %q could not be listed: %v%s", username, err, notDone)}
	case there.count() == 0 && ctx.Value(anewKey{}) == nil:
		// What authn said when a mark was to be set counts here too.
		q := nameQuestion{generation: cr.Generation, name: username}
		if v, ok := e.answers.getWithin(cr.UID, q, e.clock(), answersKept, time.Time{}); !ok || holderOf(v) == holderNobody {
			return out
		}
	}
	v, err := e.askAuthn(ctx, cr, username, nil)
	if err != nil {
		return personNames{unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
			message: fmt.Sprintf("authn did not say who holds the username %q: %v%s", username, err, notDone)}
	}
	if holderOf(v) != holderNobody {
		out.search, out.suspects = nil, append(out.suspects, username)
	}
	return out
}

// noteAccountNotFound notes that the provider has no account of the username. The time of an earlier note of the same stays.
func (e *external) noteAccountNotFound(cr *userlifecyclev1alpha1.UserLifecycle) {
	if !accountNotFound(cr) {
		cr.Status.AccountNotFound = &userlifecyclev1alpha1.AccountNotFoundStatus{
			Username: cr.Spec.Username, Realm: cr.Spec.IdentityProvider.Realm, At: metav1.NewTime(e.clock())}
	}
}

// accountNotFound: this deactivation is about no account, because there was none of the username, in this realm, when it was looked for.
func accountNotFound(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return cr.NotedNoAccount()
}

// noteFromConditions makes the note for a status that has none (written by a release without the field, or stored under a CRD without it)
// and says all the same that a deactivation in progress found no account (ConditionsSayNoAccount). Where that depends on whether the
// gateway can say which account it is, the gateway is asked here for that reason only.
func (e *external) noteFromConditions(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) {
	none, ifKnown := cr.ConditionsSayNoAccount()
	if !none {
		return
	}
	if ifKnown {
		if _, err := e.gw.Account(ctx, cr.Spec.Username); errors.Is(err, idp.ErrNoAccounts) {
			return
		}
	}
	e.noteAccountNotFound(cr)
}

// account is the identity provider for the account this UserLifecycle is about: found by the noted id, by the username before an id is
// noted, and none at all once it is noted that there was none.
func (e *external) account(cr *userlifecyclev1alpha1.UserLifecycle) idp.Gateway {
	if accountNotFound(cr) {
		return noAccount{gw: e.gw}
	}
	return idp.Pinned(e.gw, cr.Status.AccountID)
}

// noAccount answers as a provider does for an account that does not exist, whoever has the username, and sends nothing.
type noAccount struct {
	idp.NopGateway
	gw idp.Gateway
}

// AccountState is a look at the provider all the same: one that cannot be read is an error, as for every other person.
func (n noAccount) AccountState(ctx context.Context, username string, _ bool) (idp.State, error) {
	if _, err := n.gw.AccountState(ctx, username, false); err != nil {
		return idp.State{}, err
	}
	return idp.State{Disabled: true, Gone: true}, nil
}

// Enable has nothing to enable.
func (noAccount) Enable(context.Context, string) (idp.Write, error) {
	return idp.Write{}, idp.ErrUserNotFound
}

func unasked(username string, err error) personNames {
	return personNames{err: err, unanswered: true, reason: userlifecyclev1alpha1.ReasonIdentityNotChecked,
		message: fmt.Sprintf("the identity provider could not be asked for the account of %q: %v%s", username, err, notDone)}
}

// holder is whose a username on the platform is, for the claimant of the question. The people service reads authn's answer the same way.
type holder = authn.Holder

const (
	holderNobody  = authn.HolderNobody
	holderPerson  = authn.HolderPerson
	holderAnother = authn.HolderAnother
	holderUnclear = authn.HolderUnclear
	holderRetired = authn.HolderRetired
)

func holderOf(v authn.Verdict) holder { return authn.HolderOf(v) }

// heldFor is holderOf, with one addition: a username that is blocked for this account, and that nobody signed in with, is nobody's.
func heldFor(cr *userlifecyclev1alpha1.UserLifecycle, name string, v authn.Verdict) holder {
	who := holderOf(v)
	if who == holderAnother && blockedHere(cr, name) {
		return holderNobody
	}
	return who
}

// olderOf is the earlier of two times, a zero one not counting.
func olderOf(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// clearNames takes the names out of the status: they belong to a deactivation.
func clearNames(cr *userlifecyclev1alpha1.UserLifecycle) {
	dropDetermined(cr)
	cr.Status.NotedUsernames = nil
}

// dropDetermined takes out what authn confirmed at the last pass that determined the names. The noted usernames stay.
func dropDetermined(cr *userlifecyclev1alpha1.UserLifecycle) {
	cr.Status.PlatformUsernames, cr.Status.IdentityResourceUsernames, cr.Status.PlatformUsernamesDeterminedAt, cr.Status.PlatformUsernamesComplete = nil, nil, nil, nil
}

// noteNames takes the names noted by a pass into the object in hand, so that the first mark or deletion of the pass stores them.
func noteNames(cr *userlifecyclev1alpha1.UserLifecycle, n personNames) {
	if n.noted != nil {
		cr.Status.NotedUsernames = n.noted
	}
}

// maxNotedUsernames is the limit of status.notedUsernames (the CRD says the same).
const maxNotedUsernames = 64

// maxNotedUsernameLength is the length limit of an item of status.notedUsernames (the CRD says the same).
const maxNotedUsernameLength = 253

// unionOfNames is the names of all the lists, without the empty one, sorted, each once.
func unionOfNames(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, n := range l {
			if n != "" {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// setNames writes the NamesChecked condition and the names into the status.
func setNames(cr *userlifecyclev1alpha1.UserLifecycle, n personNames, now metav1.Time) {
	cond := commonv1.Condition{Type: userlifecyclev1alpha1.TypeNamesChecked, Status: metav1.ConditionFalse, Reason: n.reason, Message: n.message, LastTransitionTime: now}
	if n.determined && n.ok {
		cond.Status = metav1.ConditionTrue
	}
	if old := cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked); old.Status == cond.Status && !old.LastTransitionTime.IsZero() {
		cond.LastTransitionTime = old.LastTransitionTime // how long it has been so, whatever the reason is by now
	}
	cr.SetConditions(cond)
	noteNames(cr, n)
	if !n.determined {
		// "Not determined" and "none" must never look the same to a reader: without the time the list says nothing.
		dropDetermined(cr)
		return
	}
	// The time at which authn really answered, not the time of this pass: a remembered answer is written the same at every pass.
	if !n.answeredAt.IsZero() && n.answeredAt.Before(now.Time) {
		now = metav1.NewTime(n.answeredAt)
	}
	cr.Status.PlatformUsernamesDeterminedAt = &now
	cr.Status.PlatformUsernames, cr.Status.IdentityResourceUsernames = n.platform, n.identity
	cr.Status.PlatformUsernamesComplete = ptr.To(false) // a name from before a rename at the provider is not known to this check
}

// quotedFew names at most namesInMessage names, each cut to 40 characters, and how many more there are: a condition's message has a limit.
func quotedFew(names []string) string {
	shown := names
	if len(shown) > namesInMessage {
		shown = shown[:namesInMessage]
	}
	out := make([]string, len(shown))
	for i, n := range shown {
		if len(n) > 40 {
			n = n[:40] + "..."
		}
		out[i] = fmt.Sprintf("%q", n)
	}
	text := strings.Join(out, " or ")
	if len(names) > len(shown) {
		text += fmt.Sprintf(" and %d more", len(names)-len(shown))
	}
	return text
}

func quoted(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return strings.Join(out, " or ")
}
