package userlifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// sessionGateway has sessions open at the identity provider; a sign-out ends them.
type sessionGateway struct {
	*scriptGateway
	open       int
	listErr    error
	accountErr error // the read of the account itself fails
	asked      int
	logouts    int
}

func (g *sessionGateway) AccountState(ctx context.Context, u string, withSessions bool) (idp.State, error) {
	if g.accountErr != nil {
		return idp.State{}, g.accountErr
	}
	disabled, err := g.scriptGateway.IsDisabled(ctx, u)
	if err != nil || !disabled || !withSessions {
		return idp.State{Disabled: disabled}, err
	}
	g.asked++
	if g.listErr != nil {
		return idp.State{Disabled: true, SessionsErr: g.listErr}, nil
	}
	return idp.State{Disabled: true, Sessions: g.open}, nil
}

func (g *sessionGateway) Logout(ctx context.Context, u string) (idp.Write, error) {
	g.logouts++
	w, err := g.scriptGateway.Logout(ctx, u)
	if err == nil {
		g.open = 0
	}
	return w, err
}

// finished is a person whose end is complete: GrantsRemoved True, the sign-out recorded long ago.
func finished(t *testing.T) (*endFx, *sessionGateway) {
	t.Helper()
	return finishedWith(t, fullEnd())
}

func finishedWith(t *testing.T, ul *option.UserLifecycleOptions) (*endFx, *sessionGateway) {
	t.Helper()
	x := newEndFx(t, ul)
	x.makeBinding(t, "owned")
	g := &sessionGateway{scriptGateway: x.gateway(t)}
	x.e.gw = g
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	return x, g
}

// A session that is there after the sign-out is signed out as the first was: the time is new, GrantsRemoved goes back to False
// until the window counted from it has passed, and then it is True again.
func TestASessionAfterTheSignOutIsSignedOutAndTheTimeCountsAnew(t *testing.T) {
	x, g := finished(t)
	before, _ := x.get(t)
	old := before.Status.SessionsLoggedOutAt.DeepCopy()
	g.open = 1
	x.clk.Advance(5 * time.Minute)
	x.pass(t)
	cr, _ := x.get(t)
	if g.logouts != 1 {
		t.Fatalf("%d sign-out(s), want 1", g.logouts)
	}
	if cr.Status.SessionsLoggedOutAt == nil || !cr.Status.SessionsLoggedOutAt.Time.Equal(x.clk.Now()) || equality.Semantic.DeepEqual(old, cr.Status.SessionsLoggedOutAt) {
		t.Fatalf("sessionsLoggedOutAt %v, want the time of the new sign-out %v (was %v)", cr.Status.SessionsLoggedOutAt, x.clk.Now(), old)
	}
	x.wantCond(t, "False", "Working")
	x.clk.Advance(signInWindow + time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
	if g.logouts != 1 {
		t.Fatalf("%d sign-outs after the window, want 1", g.logouts)
	}
}

// Two looks, one sign-out: the session the first look ended is not found by the second.
func TestTwoLooksOneSignOut(t *testing.T) {
	x, g := finished(t)
	g.open = 2
	x.clk.Advance(time.Minute)
	x.pass(t)
	at1, _ := x.get(t)
	x.clk.Advance(time.Minute)
	x.pass(t)
	at2, _ := x.get(t)
	if g.logouts != 1 || !at1.Status.SessionsLoggedOutAt.Equal(at2.Status.SessionsLoggedOutAt) {
		t.Fatalf("%d sign-outs, time %v then %v", g.logouts, at1.Status.SessionsLoggedOutAt, at2.Status.SessionsLoggedOutAt)
	}
}

// No session: no sign-out, no change of any time, no write.
func TestNoSessionNothingIsWritten(t *testing.T) {
	x, g := finished(t)
	before, _ := x.get(t)
	asked := g.asked
	x.clk.Advance(time.Minute)
	x.pass(t)
	after, _ := x.get(t)
	if g.asked == asked {
		t.Fatal("the sessions were not asked")
	}
	if g.logouts != 0 {
		t.Fatalf("%d sign-out(s) with no session", g.logouts)
	}
	b, a := before.Status, after.Status
	if !equality.Semantic.DeepEqual(b.SessionsLoggedOutAt, a.SessionsLoggedOutAt) || !equality.Semantic.DeepEqual(b.AccessEndsBy, a.AccessEndsBy) ||
		!equality.Semantic.DeepEqual(b.AccountDisabledAt, a.AccountDisabledAt) || !equality.Semantic.DeepEqual(b.AccountDisabledSeenAt, a.AccountDisabledSeenAt) {
		t.Fatalf("a time changed: before %+v after %+v", b, a)
	}
	x.wantCond(t, "True", "NothingLeft")
}

// A question that fails is never "no session": GrantsRemoved is not True, no time changes, nothing is signed out.
func TestSessionsThatCannotBeReadAreNotAnEnd(t *testing.T) {
	x, g := finished(t)
	before, _ := x.get(t)
	g.listErr = errors.New("503")
	x.clk.Advance(time.Minute)
	x.pass(t)
	x.wantCond(t, "False", "Working")
	after, _ := x.get(t)
	if g.logouts != 0 || !equality.Semantic.DeepEqual(before.Status.SessionsLoggedOutAt, after.Status.SessionsLoggedOutAt) {
		t.Fatalf("%d sign-outs, time %v then %v", g.logouts, before.Status.SessionsLoggedOutAt, after.Status.SessionsLoggedOutAt)
	}
	g.listErr = nil
	x.clk.Advance(time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
}

// A session is found and the sign-out fails: the sign-out is pending, and the old time (long past) never lets GrantsRemoved be True. It
// is True again only after a sign-out succeeded and the window counted from it has passed. This holds whether or not the pass that
// found the session wrote its status: the next pass finds the session again, or finds the sign-out pending.
func TestAPendingOrFailedSignOutIsNeverAnEnd(t *testing.T) {
	x, g := finished(t)
	g.open = 1
	g.logoutErr = errors.New("the identity provider is down")
	x.mustNotBeTrue(t, 6)
	if g.open != 1 {
		t.Fatal("the session is gone although the sign-out failed")
	}
	g.logoutErr = nil
	x.clk.Advance(time.Minute)
	x.pass(t)
	if g.open != 0 {
		t.Fatal("the sign-out was not made once the identity provider answered")
	}
	x.wantCond(t, "False", "Working") // the window counts from the sign-out that succeeded
	x.clk.Advance(signInWindow + time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
}

// While the new sign-out is pending there is no end time (none is better than one that counts from the old sign-out); once it is made the
// end time counts from the new time.
func TestAccessEndsByCountsFromTheNewSignOut(t *testing.T) {
	ul := fullEnd()
	ul.SessionLifetimeSeconds, ul.SessionEndMarginSeconds = 3600, 900
	x, g := finishedWith(t, ul)
	if cr, _ := x.get(t); cr.Status.AccessEndsBy == nil {
		t.Fatal("no end time before the new session")
	}
	g.open = 1
	x.clk.Advance(5 * time.Minute)
	x.pass(t)
	cr, _ := x.get(t)
	if cr.Status.AccessEndsBy != nil {
		t.Fatalf("accessEndsBy %v in the pass that found the session", cr.Status.AccessEndsBy)
	}
	x.wantCond(t, "False", "Working")
	x.clk.Advance(time.Minute)
	x.pass(t)
	cr, _ = x.get(t)
	if cr.Status.SessionsLoggedOutAt == nil || cr.Status.AccessEndsBy == nil {
		t.Fatalf("logged out %v, accessEndsBy %v", cr.Status.SessionsLoggedOutAt, cr.Status.AccessEndsBy)
	}
	if want := cr.Status.SessionsLoggedOutAt.Add(4500 * time.Second); !cr.Status.AccessEndsBy.Time.Equal(want) {
		t.Fatalf("accessEndsBy %v, want %v (the new sign-out plus lifetime and margin)", cr.Status.AccessEndsBy, metav1.NewTime(want))
	}
}
