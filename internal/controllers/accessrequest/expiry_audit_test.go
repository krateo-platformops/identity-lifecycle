package accessrequest

import (
	"context"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// Every record an expiry leaves passes the schema's own check: the expiry, the intent and the result of the CRM cleanup at the expiry
// (erased, and erased and made again) and the intent and the result of the deletion.
func TestTheRecordsOfAnExpiryPassTheAuditSchema(t *testing.T) {
	for name, tc := range map[string]struct {
		tick    bool
		cleanup string
	}{
		"erased and made again": {true, bodyExpCRMRecreated},
		"erased":                {false, bodyExpCRMErased},
	} {
		t.Run(name, func(t *testing.T) {
			h := newExpiredRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = tc.tick })
			if !tc.tick {
				delete(h.gw.sub, h.email)
			}
			// The preview mark is read from the Namespace, which a real API server always has: without it every record says "unknown".
			if err := h.kube.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}); err != nil {
				t.Fatal(err)
			}
			if h.mustExist("old").UID == "" {
				t.Fatal("the request has no uid: a real object always has one")
			}
			h.drive(30)
			h.mustBeDeleted("old")

			h.sink.mu.Lock()
			events := append([]audit.Event(nil), h.sink.inOrder...)
			h.sink.mu.Unlock()
			seen, done := map[string]int{}, 0
			col, logger := at.NewCollector(t)
			ah := at.New(t, logger)
			for _, ev := range events {
				seen[ev.Action+" "+ev.RecordPhase]++
				if ev.Preview != audit.PreviewFalse {
					t.Errorf("%s %s: preview mark %v", ev.Action, ev.RecordPhase, ev.Preview)
				}
				if ev.Action == auditActionCRMCleanup && ev.RecordPhase == audit.RecordPhaseResult && ev.Message == tc.cleanup && ev.Outcome == audit.OutcomeSuccess {
					done++
				}
				audittest.AssertConformant(t, audit.WriterController, render(t, ev))
				ah.Emitter.Emit(context.Background(), ev)
			}
			for _, k := range []string{
				auditActionExpire + " " + audit.RecordPhaseResult,
				auditActionCRMCleanup + " " + audit.RecordPhaseIntent, auditActionCRMCleanup + " " + audit.RecordPhaseResult,
				auditActionRetentionDelete + " " + audit.RecordPhaseIntent, auditActionRetentionDelete + " " + audit.RecordPhaseResult,
			} {
				// The cleanup that makes the contact again needs several passes, each with its intent and its result.
				if n := seen[k]; n < 1 || n > 1 && !(tc.tick && strings.HasPrefix(k, auditActionCRMCleanup)) {
					t.Errorf("%q: %d record(s), want 1 (all: %v)", k, n, seen)
				}
			}
			if done != 1 {
				t.Errorf("%d result records say %q, want 1", done, tc.cleanup)
			}
			if col.Count() != len(events) {
				t.Fatalf("collector got %d records, want %d", col.Count(), len(events))
			}
			ah.AssertAllAllowed(t)
			col.CheckAuditschema(t, len(events))
		})
	}
}
