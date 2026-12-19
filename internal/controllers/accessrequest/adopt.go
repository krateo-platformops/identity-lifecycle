package accessrequest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"go.opentelemetry.io/otel"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// Adoption of the members of the join group.
//
// A user joined to the group before the join went through a GroupMembership
// was written to the identity provider directly, and so has none: the leaver,
// which removes a user's memberships by deleting their GroupMemberships, would
// leave them in the group. So the controller reads the current members of the
// group (accessRequest.group, a full path) and creates a GroupMembership for
// each member that has none, a member an administrator added by hand included.
// The leaver then removes everyone the same way.
//
// This reads memberships from the identity provider (the group by path, then
// its members, with the client the controller already has) and writes none:
// the only writer remains the KOG behind the GroupMembership.
//
// No join is claimed. The user is ALREADY a member, so the adopted
// GroupMembership is handed over like a membership of the previous release:
// its status says Member (status.member and phase Member), which the
// GroupMembership controller treats as an existing membership, so creating its
// KOG object is counted already_applied and no membership.join is recorded.
// The status is written before the GroupMembership controller first sees the
// object: it is created with the reconciliation paused (krateo.io/paused),
// given the status, and resumed. A pass that dies between the steps is
// finished by the next one.
//
// It runs as its own runnable on the poll interval (an AccessRequest poll
// would repeat it once per request, with the same answer, and would not run at
// all while no request exists), on the elected leader only.

const (
	// AnnotationAdopted marks a GroupMembership made by the adoption: its
	// value is the group path the user was found a member of. Information,
	// like AnnotationAccessRequest.
	AnnotationAdopted = "access.krateo.io/adopted-from-group"

	adoptNamePrefix = "adopted-"
	// adoptSlugMax bounds the readable part of an adopted name.
	adoptSlugMax = 40
	// adoptDefaultInterval is the interval when none is configured.
	adoptDefaultInterval = time.Minute

	reasonGroupMembershipAdopted plumbingevent.Reason = "GroupMembershipAdopted"
	actionAdoptMember            plumbingevent.Action = "AdoptMember"
)

// adoptName is the name of the GroupMembership adopted for a user: a fixed
// prefix, a readable form of the username, and a hash of the exact username,
// group and realm, so that a retry addresses the same object, two usernames
// that read alike do not share one, and the name is a valid DNS-1123 label
// whatever characters the username has.
func adoptName(spec v1alpha1.GroupMembershipSpec) string {
	sum := sha256.Sum256([]byte(spec.Username + "\x00" + spec.Group + "\x00" + spec.IdentityProvider.Realm))
	var b strings.Builder
	dash := true // no leading, and no doubled, dash
	for _, r := range strings.ToLower(usernames.Bounded(spec.Username, adoptSlugMax)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > adoptSlugMax {
		slug = strings.Trim(slug[:adoptSlugMax], "-")
	}
	if slug != "" {
		slug += "-"
	}
	return adoptNamePrefix + slug + hex.EncodeToString(sum[:])[:10]
}

type adopter struct {
	c        *connector
	interval time.Duration
	log      logging.Logger
}

func newAdopter(c *connector, interval time.Duration, log logging.Logger) *adopter {
	if interval <= 0 {
		interval = adoptDefaultInterval
	}
	return &adopter{c: c, interval: interval, log: log}
}

// Start runs the adoption now and then every interval, until ctx is done. A
// failed pass is logged and the next is the retry: it never stops the loop.
func (a *adopter) Start(ctx context.Context) error {
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		if err := a.c.adopt(ctx); err != nil {
			a.log.Info("The adoption of the members of the join group did not complete; retried next interval", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// memberKey identifies a membership by its spec.
func memberKey(s v1alpha1.GroupMembershipSpec) string {
	return s.Username + "\x00" + s.Group + "\x00" + s.IdentityProvider.Realm
}

// adopt makes one pass. The members are read between two lists of the
// GroupMemberships: a member is adopted only when neither list has a
// GroupMembership for them, whether or not it is being deleted. A membership
// made by an approval after the first list is in the second; one the leaver
// finished deleting after the members were read was in the first. A pass
// returns the errors of the users it could not adopt, after trying the rest.
func (c *connector) adopt(ctx context.Context) error {
	tr := c.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, "accessrequest.adopt_members")
	defer sp.End()

	group := c.opts.Group
	if !strings.HasPrefix(group, "/") {
		return fmt.Errorf("accessRequest.group %q is not a full path: no member is adopted", group)
	}
	realm := c.opts.KeycloakRealm
	ns := c.opts.Namespace

	have := map[string]*v1alpha1.GroupMembership{}
	list := func() error {
		l := &v1alpha1.GroupMembershipList{}
		if err := c.reader.List(ctx, l, client.InNamespace(ns)); err != nil {
			return fmt.Errorf("cannot list the GroupMemberships: %w", err)
		}
		for i := range l.Items {
			gm := &l.Items[i]
			if k := memberKey(gm.Spec); have[k] == nil || adoptionUnfinished(gm) {
				have[k] = gm
			}
		}
		return nil
	}
	if err := list(); err != nil {
		return err
	}

	o, err := c.keycloakOpts()
	if err != nil {
		return err
	}
	members, found, err := c.newMembers(o).GroupMembers(ctx, group)
	if err != nil {
		return fmt.Errorf("cannot read the members of group %q: %w", group, err)
	}
	if !found {
		c.log.Debug("The join group does not exist yet: nothing to adopt", "group", group)
		return nil
	}
	if err := list(); err != nil {
		return err
	}

	sort.Strings(members)
	var errs []error
	for _, name := range members {
		spec := v1alpha1.GroupMembershipSpec{Username: name, Group: group, IdentityProvider: v1alpha1.GroupMembershipIdentityProvider{Realm: realm}}
		gm := have[memberKey(spec)]
		switch {
		case gm == nil:
			if err := c.adoptMember(ctx, spec); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", name, err))
			}
		case adoptionUnfinished(gm):
			// Made by a pass that stopped before the end: finish it.
			if err := c.finishAdoption(ctx, gm, true); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", name, err))
			}
		}
	}
	// An adoption left paused for a user who is no longer a member is resumed
	// as an ordinary membership (the user is not in the group: it is a join).
	inGroup := map[string]bool{}
	for _, n := range members {
		inGroup[n] = true
	}
	for _, gm := range have {
		if adoptionUnfinished(gm) && !inGroup[gm.Spec.Username] {
			if err := c.finishAdoption(ctx, gm, false); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", gm.Spec.Username, err))
			}
		}
	}
	return errors.Join(errs...)
}

// adoptionUnfinished is a GroupMembership made by the adoption whose
// reconciliation is still paused.
func adoptionUnfinished(gm *v1alpha1.GroupMembership) bool {
	_, ours := gm.Annotations[AnnotationAdopted]
	return ours && meta.IsPaused(gm) && gm.DeletionTimestamp.IsZero()
}

// adoptMember creates the GroupMembership of a member that has none, paused,
// and finishes the adoption.
func (c *connector) adoptMember(ctx context.Context, spec v1alpha1.GroupMembershipSpec) error {
	gm := &v1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:        adoptName(spec),
			Namespace:   c.opts.Namespace,
			Labels:      membershipLabels(spec.Username),
			Annotations: membershipAnnotations(spec.Username),
		},
		Spec: spec,
	}
	gm.Annotations[AnnotationAdopted] = spec.Group
	gm.Annotations[meta.AnnotationKeyReconciliationPaused] = "true"
	if err := c.kube.Create(ctx, gm); err != nil {
		if !kerrors.IsAlreadyExists(err) {
			return fmt.Errorf("cannot create the GroupMembership: %w", err)
		}
		// Made since the lists (or by a pass whose answer was lost): the same
		// object, when it is for this membership.
		if err := c.reader.Get(ctx, client.ObjectKeyFromObject(gm), gm); err != nil {
			return fmt.Errorf("cannot read the GroupMembership: %w", err)
		}
		if !sameMembership(gm.Spec, spec) {
			return fmt.Errorf("GroupMembership %s exists with another membership; it is not touched", gm.Name)
		}
		if !adoptionUnfinished(gm) {
			return nil // finished or taken over: nothing to adopt
		}
	}
	return c.finishAdoption(ctx, gm, true)
}

// finishAdoption records the membership the GroupMembership is for as
// observed (member true), then resumes its reconciliation. With member false
// only the resume is done.
func (c *connector) finishAdoption(ctx context.Context, gm *v1alpha1.GroupMembership, member bool) error {
	if member && !(gm.Status.Member != nil && *gm.Status.Member && gm.Status.Phase == v1alpha1.PhaseMember) {
		base := gm.DeepCopy()
		gm.Status.Member = ptr.To(true)
		gm.Status.Phase = v1alpha1.PhaseMember
		gm.Status.GroupPath = gm.Spec.Group
		if err := c.kube.Status().Patch(ctx, gm, client.MergeFrom(base)); err != nil {
			return fmt.Errorf("cannot record the membership on GroupMembership %s: %w", gm.Name, err)
		}
	}
	base := gm.DeepCopy()
	delete(gm.Annotations, meta.AnnotationKeyReconciliationPaused)
	if err := c.kube.Patch(ctx, gm, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("cannot resume GroupMembership %s: %w", gm.Name, err)
	}
	if member {
		c.log.Info("Adopted a member of the join group", "groupMembership", gm.Name, "group", gm.Spec.Group)
		c.rec.Event(gm, plumbingevent.Normal(reasonGroupMembershipAdopted, actionAdoptMember,
			fmt.Sprintf("user %q is a member of group %q with no GroupMembership: adopted, so that the leaver removes the membership", gm.Spec.Username, gm.Spec.Group)))
		c.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonAlreadyApplied, 1)
	}
	return nil
}
