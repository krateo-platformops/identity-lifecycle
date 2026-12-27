package accessrequest

// The prior trial. The trial-reaper tears down expired trials and records the
// username in the ledger ConfigMap (key = username, value = RFC 3339 time); a
// policy then refuses that user's next sign-in. An approval of such a username
// would create a user who cannot sign in, so the administrator chooses at
// approval time (spec.priorTrialChoice):
//
//   - newTrial: remove the ledger key; the next sign-in starts a fresh trial;
//   - standard: set tenant-plans[tenant-<username>] = standard, then remove the
//     ledger key (it would otherwise still refuse the sign-in).
//
// Decisions are taken on uncached reads (the manager's API reader): a lagging
// informer has caused duplicate side effects before. Every write is a JSON
// patch guarded by a `test` operation, so a concurrent edit is never
// overwritten, and touches exactly one key.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// Defaults of the trial-reaper's ConfigMaps.
const (
	DefaultPriorTrialNamespace = "krateo-system"
	DefaultTrialLedger         = "trial-ledger"
	DefaultTenantPlans         = "tenant-plans"

	// tenantNamespacePrefix: the tenant namespace of a user, and the key of
	// its entry in tenant-plans.
	tenantNamespacePrefix = "tenant-"
	// standardPlan is the plan name the standard choice writes.
	standardPlan = "standard"
)

// Event reasons and actions of the prior trial.
const (
	reasonPriorTrialChoiceRequired plumbingevent.Reason = "PriorTrialChoiceRequired"
	reasonPriorTrialResolved       plumbingevent.Reason = "PriorTrialResolved"
	reasonPriorTrialChoiceIgnored  plumbingevent.Reason = "PriorTrialChoiceIgnored"
	reasonPriorTrialFailed         plumbingevent.Reason = "PriorTrialResolveFailed"

	actionResolvePriorTrial plumbingevent.Action = "ResolvePriorTrial"
)

// priorTrialPlan is the resolution Observe decided on: the choice to carry out
// before anything is created.
type priorTrialPlan struct {
	choice string
}

// ledgerRead is one uncached read of the ledger for a username.
type ledgerRead struct {
	found bool
	value string
}

func (e *external) priorTrialOn() bool { return e.opts.PriorTrial != nil }

func tenantKey(username string) string { return tenantNamespacePrefix + username }

// normalizeExpiry is the ledger's value as RFC 3339 UTC when it parses, the
// raw value when it does not (the key's presence is what refuses a sign-in).
func normalizeExpiry(v string) string {
	v = strings.TrimSpace(v)
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return v
}

// readLedger reads the trial ledger, uncached. A missing ConfigMap is "no
// prior trial", never an error.
func (e *external) readLedger(ctx context.Context, username string) (ledgerRead, error) {
	pt := e.opts.PriorTrial
	cm := &corev1.ConfigMap{}
	err := e.reader.Get(ctx, client.ObjectKey{Namespace: pt.Namespace, Name: pt.LedgerName}, cm)
	if kerrors.IsNotFound(err) {
		return ledgerRead{}, nil
	}
	if err != nil {
		return ledgerRead{}, actionable.With(errortext.With(err, "cannot read the trial ledger ConfigMap"),
			fmt.Sprintf("cannot read the trial ledger %s/%s: %s", pt.Namespace, pt.LedgerName, errortext.PublicText(err, errortext.Object{}, "")))
	}
	v, ok := cm.Data[username]
	return ledgerRead{found: ok, value: v}, nil
}

// observePriorTrial exposes status.priorTrial.expiredAt for a request that is
// pending a decision. Best effort: a read failure leaves the status as it is
// and never fails the reconcile (an approval re-reads and fails closed).
func (e *external) observePriorTrial(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	if !e.priorTrialOn() || cr.Status.KeycloakUserID != "" {
		return
	}
	if pt := cr.Status.PriorTrial; pt != nil && pt.Resolution != "" {
		return
	}
	lr, err := e.readLedger(ctx, cr.Spec.Username)
	if err != nil {
		e.log.Info("Cannot read the trial ledger for a pending request", "error", err.Error())
		return
	}
	setPriorTrialStatus(cr, lr)
}

// setPriorTrialStatus records what the ledger holds for an unresolved request:
// expiredAt when the username is a key, the ignored choice when it is not and
// one was given, nothing otherwise.
func setPriorTrialStatus(cr *accessrequestv1alpha1.AccessRequest, lr ledgerRead) {
	st := &cr.Status
	switch {
	case lr.found:
		st.PriorTrial = &accessrequestv1alpha1.PriorTrialStatus{ExpiredAt: normalizeExpiry(lr.value)}
	case cr.Spec.PriorTrialChoice != "":
		st.PriorTrial = &accessrequestv1alpha1.PriorTrialStatus{IgnoredChoice: cr.Spec.PriorTrialChoice}
	default:
		st.PriorTrial = nil
	}
}

// priorTrialGate runs on an approval whose username is available, before
// anything is created. It returns a Ready condition when the request must wait
// (nothing is written then), and sets e.priorTrial when a choice is to be
// carried out in Update. A read error fails closed.
func (e *external) priorTrialGate(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (*commonv1.Condition, error) {
	if !e.priorTrialOn() {
		return nil, nil
	}
	st := &cr.Status
	if pt := st.PriorTrial; pt != nil && pt.Resolution != "" {
		return nil, nil // done: the entry was removed, nothing more to decide
	}
	lr, err := e.readLedger(ctx, cr.Spec.Username)
	if err != nil {
		c := notReady(accessrequestv1alpha1.ReasonPriorTrialUnreadable, actionable.Text(err)+"; nothing was created, retried with backoff")
		return &c, reconciler.ReadyAssessed(err)
	}
	prev := st.PriorTrial
	setPriorTrialStatus(cr, lr)
	choice := cr.Spec.PriorTrialChoice

	if !lr.found {
		if choice != "" && (prev == nil || prev.IgnoredChoice != choice) {
			e.rec.Event(cr, plumbingevent.Normal(reasonPriorTrialChoiceIgnored, actionResolvePriorTrial,
				fmt.Sprintf("spec.priorTrialChoice %s ignored: %q has no expired trial in the ledger", choice, cr.Spec.Username)))
		}
		return nil, nil
	}

	expired := st.PriorTrial.ExpiredAt
	if choice == "" {
		msg := fmt.Sprintf("the trial of %q expired on %s; set spec.priorTrialChoice to newTrial or standard to create the user (nothing was created)", cr.Spec.Username, expired)
		if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonPriorTrialChoiceRequired {
			e.rec.Event(cr, plumbingevent.Warning(reasonPriorTrialChoiceRequired, actionResolvePriorTrial, errors.New(msg)))
		}
		st.Phase = accessrequestv1alpha1.PhaseAwaitingPriorTrialChoice
		c := notReady(accessrequestv1alpha1.ReasonPriorTrialChoiceRequired, msg)
		return &c, nil
	}
	if choice == accessrequestv1alpha1.PriorTrialStandard {
		// The ConfigMap is never created: without it the choice cannot be
		// carried out, and the ledger is left alone (no half resolution).
		if _, found, err := e.readPlans(ctx, cr.Spec.Username); err != nil {
			c := notReady(accessrequestv1alpha1.ReasonPriorTrialUnreadable, actionable.Text(err)+"; nothing was created, retried with backoff")
			return &c, reconciler.ReadyAssessed(err)
		} else if !found {
			pt := e.opts.PriorTrial
			c := notReady(accessrequestv1alpha1.ReasonTenantPlansNotFound, fmt.Sprintf(
				"spec.priorTrialChoice is standard but ConfigMap %s/%s does not exist (it is not created); nothing was written", pt.Namespace, pt.PlansName))
			return &c, nil
		}
	}
	e.priorTrial = &priorTrialPlan{choice: choice}
	return nil, nil
}

type plansRead struct {
	value string
	has   bool
	rv    string
	data  bool
}

// readPlans reads tenant-plans (uncached): found is false when the ConfigMap
// does not exist. The returned plansRead is the entry of the user's tenant.
func (e *external) readPlans(ctx context.Context, username string) (plansRead, bool, error) {
	pt := e.opts.PriorTrial
	cm := &corev1.ConfigMap{}
	err := e.reader.Get(ctx, client.ObjectKey{Namespace: pt.Namespace, Name: pt.PlansName}, cm)
	if kerrors.IsNotFound(err) {
		return plansRead{}, false, nil
	}
	if err != nil {
		return plansRead{}, false, actionable.With(errortext.With(err, "cannot read the tenant plans ConfigMap"),
			fmt.Sprintf("cannot read %s/%s: %s", pt.Namespace, pt.PlansName, errortext.PublicText(err, errortext.Object{}, "")))
	}
	v, ok := cm.Data[tenantKey(username)]
	return plansRead{value: v, has: ok, rv: cm.ResourceVersion, data: cm.Data != nil}, true, nil
}

// jsonPointer escapes a key as one JSON Pointer segment (RFC 6901).
func jsonPointer(key string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
}

type patchOp map[string]any

func (e *external) patchConfigMap(ctx context.Context, name string, ops []patchOp) error {
	pt := e.opts.PriorTrial
	b, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: pt.Namespace, Name: name}}
	return e.kube.Patch(ctx, cm, client.RawPatch(types.JSONPatchType, b))
}

// setStandardPlan sets tenant-plans[tenant-<username>] = standard: a test of
// the value read (or of the resourceVersion when the key is absent) and then
// the write, so a concurrent edit makes it fail instead of being overwritten.
// It returns the previous plan ("" when none).
func (e *external) setStandardPlan(ctx context.Context, username string) (previous string, err error) {
	pt := e.opts.PriorTrial
	key := tenantKey(username)
	cur, found, err := e.readPlans(ctx, username)
	if err != nil {
		return "", err
	}
	if !found {
		return "", actionable.With(errortext.With(errPlansMissing, "the tenant plans ConfigMap does not exist"),
			fmt.Sprintf("ConfigMap %s/%s does not exist: %s", pt.Namespace, pt.PlansName, errPlansMissing.Error()))
	}
	if cur.has && cur.value == standardPlan {
		return standardPlan, nil // already done
	}
	var ops []patchOp
	switch {
	case cur.has:
		ops = []patchOp{
			{"op": "test", "path": "/data/" + jsonPointer(key), "value": cur.value},
			{"op": "replace", "path": "/data/" + jsonPointer(key), "value": standardPlan},
		}
	case cur.data:
		ops = []patchOp{
			{"op": "test", "path": "/metadata/resourceVersion", "value": cur.rv},
			{"op": "add", "path": "/data/" + jsonPointer(key), "value": standardPlan},
		}
	default:
		ops = []patchOp{
			{"op": "test", "path": "/metadata/resourceVersion", "value": cur.rv},
			{"op": "add", "path": "/data", "value": map[string]string{key: standardPlan}},
		}
	}
	if err := e.patchConfigMap(ctx, pt.PlansName, ops); err != nil {
		// A lost race is judged on a fresh read: another writer may have
		// made exactly this entry.
		if now, ok, rerr := e.readPlans(ctx, username); rerr == nil && ok && now.has && now.value == standardPlan {
			return cur.value, nil
		}
		return "", actionable.With(errortext.With(err, "cannot set the plan of the tenant in the tenant plans ConfigMap"),
			fmt.Sprintf("cannot set %s in %s/%s: %s", key, pt.Namespace, pt.PlansName, errortext.PublicText(err, errortext.Object{}, "")))
	}
	return cur.value, nil
}

var errPlansMissing error = errortext.New("tenant-plans is missing")

// removeLedgerKey removes the username from the ledger, guarded by a test of
// the value just read. Gone already is done.
func (e *external) removeLedgerKey(ctx context.Context, username string) (removed bool, err error) {
	pt := e.opts.PriorTrial
	lr, err := e.readLedger(ctx, username)
	if err != nil {
		return false, err
	}
	if !lr.found {
		return false, nil
	}
	path := "/data/" + jsonPointer(username)
	if err := e.patchConfigMap(ctx, pt.LedgerName, []patchOp{
		{"op": "test", "path": path, "value": lr.value},
		{"op": "remove", "path": path},
	}); err != nil {
		if now, rerr := e.readLedger(ctx, username); rerr == nil && !now.found {
			return false, nil // removed by someone else in between
		}
		return false, actionable.With(errortext.With(err, "cannot remove the username from the trial ledger ConfigMap"),
			fmt.Sprintf("cannot remove %q from the trial ledger %s/%s: %s", username, pt.Namespace, pt.LedgerName, errortext.PublicText(err, errortext.Object{}, "")))
	}
	return true, nil
}

// resolvePriorTrial carries out the choice, before the identity-provider user
// exists: tenant-plans first (standard), then the ledger key. Each write is
// idempotent, so a pass that died in between is simply redone. The resolution
// is recorded in the status only once both are done.
func (e *external) resolvePriorTrial(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, choice string) error {
	ctx, end := e.span(ctx, "accessrequest.resolve_prior_trial")
	defer end()

	fail := func(err error) error {
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonPriorTrialResolveFailed, actionable.Text(err)+"; nothing was created, retried with backoff"))
		e.rec.Event(cr, plumbingevent.Warning(reasonPriorTrialFailed, actionResolvePriorTrial, err))
		return err
	}
	var detail string
	if choice == accessrequestv1alpha1.PriorTrialStandard {
		prev, err := e.setStandardPlan(ctx, cr.Spec.Username)
		if err != nil {
			if errors.Is(err, errPlansMissing) {
				cr.SetConditions(notReady(accessrequestv1alpha1.ReasonTenantPlansNotFound, actionable.Text(err)+" (it is not created); nothing was written"))
				return err
			}
			return fail(err)
		}
		detail = fmt.Sprintf("set %s to %s in %s/%s", tenantKey(cr.Spec.Username), standardPlan, e.opts.PriorTrial.Namespace, e.opts.PriorTrial.PlansName)
		if prev != "" && prev != standardPlan {
			detail += fmt.Sprintf(" (it was %q)", prev)
		}
		detail += " and "
	}
	if _, err := e.removeLedgerKey(ctx, cr.Spec.Username); err != nil {
		return fail(err)
	}
	detail += fmt.Sprintf("removed %q from the trial ledger %s/%s", cr.Spec.Username, e.opts.PriorTrial.Namespace, e.opts.PriorTrial.LedgerName)

	at := metav1.Time{Time: e.now()}
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.PriorTrial == nil {
			st.PriorTrial = &accessrequestv1alpha1.PriorTrialStatus{}
		}
		st.PriorTrial.IgnoredChoice = ""
		st.PriorTrial.Resolution = choice
		st.PriorTrial.ResolvedAt = &at
	}); err != nil {
		e.log.Info("Resolved the prior trial, but cannot persist it", "detail", detail)
		return errortext.With(err, "resolved the prior trial, but cannot persist it")
	}
	e.log.Info("Resolved the prior trial", "choice", choice)
	e.rec.Event(cr, plumbingevent.Normal(reasonPriorTrialResolved, actionResolvePriorTrial,
		fmt.Sprintf("prior trial resolved as %s: %s", choice, detail)))
	return nil
}
