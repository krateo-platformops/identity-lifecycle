package userlifecycle

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// What the status says about a read that failed carries no address of the provider and no account id.
func TestAccountDeletionMessageNamesNoAddress(t *testing.T) {
	down := &url.Error{Op: "Get", URL: "https://idp.example.com/admin/realms/realm1/users/" + accountID, Err: syscall.ECONNREFUSED}
	for name, c := range map[string]struct {
		breaks func(*deleteGateway)
		reason string
	}{
		"the links":   {func(g *deleteGateway) { g.linksErr = down }, userlifecyclev1alpha1.ReasonDeletionLinksUnreadable},
		"the account": {func(g *deleteGateway) { g.accountReadErr = down }, userlifecyclev1alpha1.ReasonDeletionUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			c.breaks(f.gw)
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			f.wantNoDelete(t, name+" cannot be read")
			d := f.del(t)
			if d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != c.reason ||
				!strings.Contains(d.Message, "cannot be read") || strings.Contains(d.Message, "example.com") || strings.Contains(d.Message, accountID) {
				t.Fatalf("status %+v", d)
			}
		})
	}
}

// leavingGateway can delete an account and can list and leave its groups.
type leavingGateway struct {
	*deleteGateway
	groups *groupGateway
}

// Account answers by name as the provider does: the account is there until it is deleted.
func (g leavingGateway) Account(ctx context.Context, username string) (idp.Account, error) {
	if g.reused || g.done {
		return g.deleteGateway.Account(ctx, username)
	}
	return idp.Account{Found: true, ID: accountID, Username: username}, nil
}

func (g leavingGateway) AccountGroups(ctx context.Context, id string) ([]idp.AccountGroup, error) {
	return g.groups.AccountGroups(ctx, id)
}

func (g leavingGateway) LeaveGroup(ctx context.Context, account, id string) (idp.Write, error) {
	return g.groups.LeaveGroup(ctx, account, id)
}

// newLeavingFx has both steps on: the person's groups at the provider and the deletion of the account.
func newLeavingFx(t *testing.T, period time.Duration, groups *groupGateway, keep ...string) *delFx {
	t.Helper()
	f := newDelFx(t, period)
	f.e.gw = leavingGateway{deleteGateway: f.gw, groups: groups}
	withProviderGroups(f.e, keep...)
	return f
}

// endedWithin passes every 15 seconds until GrantsRemoved is True, and says what it waited for.
func (f *delFx) endedWithin(t *testing.T, limit time.Duration) {
	t.Helper()
	start, said := f.clk.Now(), ""
	for f.clk.Now().Sub(start) <= limit {
		f.pass(t)
		cr, _ := f.get(t)
		c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
		if now := string(c.Status) + "/" + string(c.Reason) + ": " + c.Message; now != said {
			t.Logf("after %s: %s", f.clk.Now().Sub(start), now)
			said = now
		}
		if c.Status == "True" {
			return
		}
		f.clk.Advance(15 * time.Second)
	}
	t.Fatalf("GrantsRemoved did not become True within %s: %s", limit, said)
}

// A group that is refused holds the end of access, so a due deletion sends nothing. Once the group is gone the end is reported, the date is
// worked out anew, and the account is deleted only after the period and never earlier than 24 hours after the date was first shown.
func TestAccountDeletionWaitsForARefusedGroup(t *testing.T) {
	const period = time.Hour // shorter than the 24 hours, so that both limits are seen
	groups := newGroupGateway("/locked")
	groups.fail["id-locked"] = http.StatusForbidden
	f := newLeavingFx(t, period, groups)
	for i := 0; i < 6; i++ {
		f.pass(t)
		f.clk.Advance(15 * time.Second)
	}
	f.clk.Advance(30 * time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "a group is refused")
	f.wantCond(t, "False", string(userlifecyclev1alpha1.ReasonRefused)) // held by the refusal, not by something that could not be read
	if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded {
		t.Fatalf("status %+v, want Blocked/AccessNotEnded", d)
	}

	delete(groups.fail, "id-locked")
	f.endedWithin(t, 15*time.Minute)
	cr, _ := f.get(t)
	end := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).LastTransitionTime.Time
	d := f.del(t)
	if d == nil || d.State != userlifecyclev1alpha1.AccountDeletionWaiting || d.DueAt == nil || d.ShownAt == nil {
		t.Fatalf("status %+v, want Waiting with a new date", d)
	}
	if d.DueAt.Time.Before(end.Add(period)) || d.DueAt.Time.Before(d.ShownAt.Time.Add(24*time.Hour)) {
		t.Fatalf("due %s, end %s, shown %s", d.DueAt, end, d.ShownAt)
	}
	f.clk.Advance(2 * time.Hour) // the period has passed, the 24 hours have not
	f.passes(t, 3)
	f.wantNoDelete(t, "inside the 24 hours")
	f.clk.Advance(23 * time.Hour)
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 || f.gw.deleted[0] != accountID {
		t.Fatalf("deleted %v, want the id %q once", f.gw.deleted, accountID)
	}
}

// A group the settings keep doesn't hold the deletion back.
func TestAccountDeletionGoesOnWithAKeptGroup(t *testing.T) {
	groups := newGroupGateway("/platform/admins")
	f := newLeavingFx(t, delPeriod, groups, "/platform/admins")
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 || len(groups.removed) != 0 {
		t.Fatalf("deleted %v, taken out of %v", f.gw.deleted, groups.removed)
	}
}
