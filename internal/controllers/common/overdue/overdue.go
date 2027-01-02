// Package overdue reports deletions that are due and held back, so that none goes unnoticed: how many, by kind and fixed reason, and how old
// the oldest is. Nothing here names a person or an object.
//
// The numbers are computed afresh from the objects at every pass and handed to Set; nothing is counted up. A gauge is created only where the
// period it reports on is switched on, and from then on it reports at every collection, 0 included, so that a missing series means the
// controller is not running. A process whose last pass is older than MaxStale (a replica that is not the leader, or one that lost the lead) reports
// nothing, and the series comes back with the first pass after a change of leader.
package overdue

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	// MetricHeld: deletions that are due and held back. Attributes: kind, reason, class.
	MetricHeld = "krateo.identity.deletion.held"
	// MetricOldestAge: seconds since the oldest held-back deletion was due. Attributes: kind, class.
	MetricOldestAge = "krateo.identity.deletion.held.oldest_age_seconds"

	// KindAccessRequest, KindAccount and KindAccountInvitation are the values of the attribute kind.
	KindAccessRequest = "access_request"
	KindAccount       = "account"
	// KindAccountInvitation is an AccountInvitation past its period.
	KindAccountInvitation = "account_invitation"

	// ReasonOther collects a reason that is not in the fixed list of the kind.
	ReasonOther = "Other"

	// ClassFault: something is wrong and a person has to look. ClassExpected: held back on purpose or by a state of the world that a person
	// resolves in the ordinary course.
	ClassFault    = "fault"
	ClassExpected = "expected"
)

// Classes is the ONE table that says which class each reason of a held-back deletion belongs to. A reason that is not in it counts as a fault
// (and, in the gauge, as Other).
var Classes = map[string]string{
	"AuditRecordNotConfirmed":           ClassFault,
	"AuditPlaneOff":                     ClassFault,
	"ObjectsUnreadable":                 ClassFault,
	"DeclaredUsersUnreadable":           ClassFault,
	"LinksUnreadable":                   ClassFault,
	"NamesNotSettled":                   ClassFault,
	"DeleteFailed":                      ClassFault,
	"AccessNotEnded":                    ClassFault,
	"AccountListNotConfirmed":           ClassFault,
	"ProvisioningInProgress":            ClassFault,
	"CRMCleanupPending":                 ClassFault,
	"SignInNotKnown":                    ClassFault,
	"AccountUnreadable":                 ClassFault,
	"AccessRequestEnding":               ClassFault,
	ReasonOther:                         ClassFault,
	"DeclaredUser":                      ClassExpected,
	"AccountEnabled":                    ClassExpected,
	"AccountNotDisabledByThisLifecycle": ClassExpected,
	"InvitationWouldCreateAccount":      ClassExpected,
	"AccessRequestWouldCreateAccount":   ClassExpected,
	"LinkedToIdentityProvider":          ClassExpected,
	"NoIdentityProvider":                ClassExpected,
	"LinkStillValid":                    ClassExpected,
	"AccountLeftDisabled":               ClassExpected,
	"UsernamesUnclear":                  ClassFault,
	"UsernameNotRetired":                ClassFault,
	"AccountExistsAgain":                ClassFault,
	"AnotherAccountHasUsername":         ClassFault,
	"UsernameOfAnotherIdentity":         ClassFault,
	"UsernameNotProven":                 ClassFault,
	"RetirementNotAvailable":            ClassExpected,
	"ObjectsLeft":                       ClassFault,
	"WaitingForOwner":                   ClassExpected,
	"DeclaredElsewhere":                 ClassExpected,
}

// ClassOf is the class of a reason; an unknown one is a fault.
func ClassOf(reason string) string {
	if c, ok := Classes[reason]; ok {
		return c
	}
	return ClassFault
}

// An Item is one deletion that is due and held back.
type Item struct {
	Reason string
	DueAt  time.Time
}

// A Gauge reports the held-back deletions of one kind.
type Gauge struct {
	kind     string
	reasons  []string
	maxStale time.Duration
	now      func() time.Time

	mu    sync.Mutex
	items []Item
	at    time.Time
	valid bool
}

// New registers the gauges for kind with the fixed list of its reasons. now may be nil (time.Now).
func New(mp metric.MeterProvider, scope, kind string, reasons []string, maxStale time.Duration, now func() time.Time) (*Gauge, error) {
	if now == nil {
		now = time.Now
	}
	g := &Gauge{kind: kind, reasons: append(append([]string(nil), reasons...), ReasonOther), maxStale: maxStale, now: now}
	m := mp.Meter(scope)
	held, err := m.Int64ObservableGauge(MetricHeld,
		metric.WithDescription("Deletions that are due and held back, by kind and reason. 0 when nothing is held back."))
	if err != nil {
		return nil, err
	}
	age, err := m.Int64ObservableGauge(MetricOldestAge, metric.WithUnit("s"),
		metric.WithDescription("Seconds since the oldest held-back deletion was due, by kind. 0 when nothing is held back."))
	if err != nil {
		return nil, err
	}
	_, err = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		counts, oldest, ok := g.snapshot()
		if !ok {
			return nil
		}
		for _, r := range g.reasons {
			o.ObserveInt64(held, counts[r], metric.WithAttributes(attribute.String("kind", g.kind), attribute.String("reason", r), attribute.String("class", ClassOf(r))))
		}
		for _, c := range []string{ClassFault, ClassExpected} {
			o.ObserveInt64(age, oldest[c], metric.WithAttributes(attribute.String("kind", g.kind), attribute.String("class", c)))
		}
		return nil
	}, held, age)
	if err != nil {
		return nil, err
	}
	return g, nil
}

// Set replaces what is reported with the result of one pass over all the objects.
func (g *Gauge) Set(items []Item) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.items, g.at, g.valid = append([]Item(nil), items...), g.now(), true
}

// snapshot is the counts per reason and the age of the oldest in seconds; ok is false while the last pass is older than maxStale.
func (g *Gauge) snapshot() (counts, oldest map[string]int64, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if !g.valid || now.Sub(g.at) > g.maxStale {
		return nil, nil, false
	}
	known := map[string]bool{}
	for _, r := range g.reasons {
		known[r] = true
	}
	counts, oldest = map[string]int64{}, map[string]int64{ClassFault: 0, ClassExpected: 0}
	for _, it := range g.items {
		r := it.Reason
		if !known[r] {
			r = ReasonOther
		}
		counts[r]++
		c := ClassOf(r)
		if age := int64(now.Sub(it.DueAt).Seconds()); age > oldest[c] {
			oldest[c] = age
		}
	}
	return counts, oldest, true
}
