package groupmembership

import (
	"context"
	"slices"
	"testing"

	"github.com/krateo-platformops/audit"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// Every record of a join or a leave carries error.type when it says the change did not complete, from the closed list of the audit library, and
// carries none when it succeeded. The schema check does not demand the key, so this is the place that does.
func TestAMembershipRecordCarriesAnErrorTypeExactlyWhenItFailed(t *testing.T) {
	type result struct {
		action, verb, outcome string
		fixture               *auditFixture
		do                    func(*auditFixture) error
	}
	join := func(f *auditFixture) error { return f.e.Create(context.Background(), f.cr) }
	leave := func(f *auditFixture) error { return f.e.Delete(context.Background(), f.cr) }
	holder := newAuditFixture(t, nil, nil)
	for name, c := range map[string]result{
		"join succeeds":  {auditActionJoinGroup, "create", audit.OutcomeSuccess, newAuditFixture(t, nil, nil), join},
		"join fails":     {auditActionJoinGroup, "create", audit.OutcomeFailure, newAuditFixture(t, nil, map[string]bool{"create": true}), join},
		"leave succeeds": {auditActionLeaveGroup, "delete", audit.OutcomeSuccess, newAuditFixture(t, nil, nil, memberKOG(holder, true)), leave},
		"leave fails":    {auditActionLeaveGroup, "delete", audit.OutcomeFailure, newAuditFixture(t, nil, map[string]bool{"delete": true}, memberKOG(holder, true)), leave},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.fixture
			f.settle(t)
			err := c.do(f)
			if (c.outcome == audit.OutcomeFailure) != (err != nil) {
				t.Fatalf("outcome %s, error %v", c.outcome, err)
			}
			recs := at.Pick(f.records(), c.action, c.verb, c.outcome)
			if len(recs) != 1 {
				t.Fatalf("%d records of %s with the outcome %s, want 1", len(recs), c.action, c.outcome)
			}
			v, has := at.Attrs(recs[0])[audit.KeyErrorType]
			switch {
			case c.outcome == audit.OutcomeSuccess && has:
				t.Errorf("error.type %q on a success", v)
			case c.outcome == audit.OutcomeFailure && !has:
				t.Error("no error.type on a failure")
			case c.outcome == audit.OutcomeFailure && !slices.Contains(audit.ErrorTypes(), v):
				t.Errorf("error.type %q is not on the library's list", v)
			}
		})
	}
}
