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
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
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

	reasonGroupMembershipAdopted           plumbingevent.Reason = "GroupMembershipAdopted"
	reasonGroupMembershipAdoptionWithdrawn plumbingevent.Reason = "GroupMembershipAdoptionWithdrawn"
	actionAdoptMember                      plumbingevent.Action = "AdoptMember"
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

// memberKey identifies a membership: user, group path and realm.
func memberKey(username, path, realm string) string {
	return username + "\x00" + path + "\x00" + realm
}

// coveredPath is the path of the group a GroupMembership asserts the
// membership of, judged against the join group's path:
//   - a spec.group that is a path is that path;
//   - a legacy bare name is the status.groupPath the controller resolved it to,
//     when set;
//   - else (not resolved yet) a bare name covers the join group when the join
//     group is top-level and the name is its one segment;
//   - otherwise "" (it covers nothing of ours).
func coveredPath(gm *v1alpha1.GroupMembership, join string) string {
	switch g := gm.Spec.Group; {
	case strings.HasPrefix(g, "/"):
		return g
	case gm.Status.GroupPath != "":
		return gm.Status.GroupPath
	case strings.Count(join, "/") == 1 && g == strings.TrimPrefix(join, "/"):
		return join
	}
	return ""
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

	have := map[string]*v1alpha1.GroupMembership{}
	list := func() error {
		l := &v1alpha1.GroupMembershipList{}
		if err := c.reader.List(ctx, l); err != nil {
			return fmt.Errorf("cannot list the GroupMemberships: %w", err)
		}
		for i := range l.Items {
			gm := &l.Items[i]
			// Any GroupMembership of any namespace (the realm chart's, a tenant's)
			// already asserts the membership it names: a second one would make
			// two owners of one membership.
			k := memberKey(gm.DeclaredUsername(), coveredPath(gm, group), gm.Spec.IdentityProvider.Realm)
			if have[k] == nil || c.unfinished(gm) {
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
	r := c.newMembers(o)
	members, found, err := r.GroupMembers(ctx, group)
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
		gm := have[memberKey(name, group, realm)]
		switch {
		case gm == nil:
			if err := c.adoptMember(ctx, r, spec); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", name, err))
			}
		case c.unfinished(gm):
			// Made by a pass that stopped before the end: finish it.
			if err := c.finishAdoption(ctx, r, gm); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", name, err))
			}
		}
	}
	// An adoption left paused for a user who is not a member any more never
	// took effect: it is withdrawn, never resumed (resuming it would make the
	// KOG add the user back to the group).
	inGroup := map[string]bool{}
	for _, n := range members {
		inGroup[n] = true
	}
	for _, gm := range have {
		if c.unfinished(gm) && !inGroup[gm.DeclaredUsername()] {
			if err := c.withdrawAdoption(ctx, gm); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", gm.Spec.Username, err))
			}
		}
	}
	return errors.Join(errs...)
}

// unfinished is a GroupMembership made by the adoption whose
// reconciliation is still paused, and that nobody is deleting.
func (c *connector) unfinished(gm *v1alpha1.GroupMembership) bool {
	_, ours := gm.Annotations[AnnotationAdopted]
	return ours && gm.Namespace == c.opts.Namespace && meta.IsPaused(gm) && gm.DeletionTimestamp.IsZero()
}

// adoptMember creates the GroupMembership of a member that has none, paused,
// and finishes the adoption.
func (c *connector) adoptMember(ctx context.Context, r idp.GroupMemberReader, spec v1alpha1.GroupMembershipSpec) error {
	gm := provisioning.NewMembership(c.opts.Namespace, adoptName(spec), spec)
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
		if !provisioning.SameMembership(gm.Spec, spec) {
			return fmt.Errorf("GroupMembership %s exists with another membership; it is not touched", gm.Name)
		}
		if !c.unfinished(gm) {
			return nil // finished or taken over: nothing to adopt
		}
	}
	return c.finishAdoption(ctx, r, gm)
}

// finishAdoption confirms that the user is still a direct member of the group,
// records the membership the GroupMembership is for as observed, then resumes
// its reconciliation. A user who is not a member any more is not adopted: the
// GroupMembership is withdrawn. What is left is the window between the
// confirmation and the KOG's first PUT.
func (c *connector) finishAdoption(ctx context.Context, r idp.GroupMemberReader, gm *v1alpha1.GroupMembership) error {
	still, err := r.IsMember(ctx, gm.Spec.Group, gm.Spec.Username)
	if err != nil {
		return fmt.Errorf("cannot confirm the membership of GroupMembership %s: %w", gm.Name, err)
	}
	if !still {
		return c.withdrawAdoption(ctx, gm)
	}
	if !(gm.Status.Member != nil && *gm.Status.Member && gm.Status.Phase == v1alpha1.PhaseMember) {
		wrote, err := c.patchAsRead(ctx, gm, c.unfinished, func(next *v1alpha1.GroupMembership) {
			next.Status.Member = ptr.To(true)
			next.Status.Phase = v1alpha1.PhaseMember
			next.Status.GroupPath = next.Spec.Group
		}, func(next *v1alpha1.GroupMembership, p client.Patch) error { return c.kube.Status().Patch(ctx, next, p) })
		if err != nil {
			return fmt.Errorf("cannot record the membership on GroupMembership %s: %w", gm.Name, err)
		}
		if !wrote {
			return nil // finished, taken over or replaced since it was read: nothing to adopt
		}
	}
	if resumed, err := c.unpause(ctx, gm, c.unfinished); err != nil || !resumed {
		return err
	}
	c.log.Info("Adopted a member of the join group", "groupMembership", gm.Name, "group", gm.Spec.Group)
	c.rec.Event(gm, plumbingevent.Normal(reasonGroupMembershipAdopted, actionAdoptMember,
		fmt.Sprintf("user %q is a member of group %q with no GroupMembership: adopted, so that the leaver removes the membership", gm.Spec.Username, gm.Spec.Group)))
	c.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonAlreadyApplied, 1)
	return nil
}

// unpause resumes the reconciliation of gm. It is false, and nothing is
// written, when gm changed and is not to be resumed any more (patchAsRead).
func (c *connector) unpause(ctx context.Context, gm *v1alpha1.GroupMembership, still func(*v1alpha1.GroupMembership) bool) (bool, error) {
	wrote, err := c.patchAsRead(ctx, gm, still, func(next *v1alpha1.GroupMembership) {
		delete(next.Annotations, meta.AnnotationKeyReconciliationPaused)
	}, func(next *v1alpha1.GroupMembership, p client.Patch) error { return c.kube.Patch(ctx, next, p) })
	if err != nil {
		return false, fmt.Errorf("cannot resume GroupMembership %s: %w", gm.Name, err)
	}
	return wrote, nil
}

// patchAsRead patches gm only as it was read: the patch carries the
// resourceVersion. A conflict is expected (the GroupMembership controller
// writes its paused condition at about this time), so gm is read again
// (uncached) and patched again, in the same pass. It is false, and nothing is
// written, when what is read then is another object of the name, is for another
// membership, or is not what still asks for.
func (c *connector) patchAsRead(ctx context.Context, gm *v1alpha1.GroupMembership, still func(*v1alpha1.GroupMembership) bool,
	mutate func(*v1alpha1.GroupMembership), patch func(*v1alpha1.GroupMembership, client.Patch) error) (bool, error) {
	uid, spec, wrote := gm.UID, *gm.Spec.DeepCopy(), false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		next := gm.DeepCopy()
		mutate(next)
		err := patch(next, client.MergeFromWithOptions(gm, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			*gm, wrote = *next, true
			return nil
		}
		if !kerrors.IsConflict(err) {
			return err
		}
		fresh := &v1alpha1.GroupMembership{}
		if gerr := c.reader.Get(ctx, client.ObjectKeyFromObject(gm), fresh); gerr != nil {
			return gerr
		}
		if fresh.UID != uid || !provisioning.SameMembership(fresh.Spec, spec) || !still(fresh) {
			return nil
		}
		*gm = *fresh
		return err
	})
	return wrote, err
}

// withdrawAdoption removes an adoption of a user who is not a member (any
// more). The object is deleted FIRST, while still paused, and only then is the
// pause lifted if it is still there (a finalizer holds it): the GroupMembership
// controller then runs its deletion path, whose Observe, finding no KOG object
// for a deleted GroupMembership, reports it gone without reaching Create, so
// no KOG object is made and the KOG never writes the membership. Nothing is
// audited: nothing was done to the identity provider. Another object made
// under the name since is neither deleted nor resumed.
func (c *connector) withdrawAdoption(ctx context.Context, gm *v1alpha1.GroupMembership) error {
	if err := c.kube.Delete(ctx, gm, client.Preconditions{UID: &gm.UID}); err != nil && !kerrors.IsNotFound(err) {
		return fmt.Errorf("cannot withdraw GroupMembership %s: %w", gm.Name, err)
	}
	cur := &v1alpha1.GroupMembership{}
	switch err := c.reader.Get(ctx, client.ObjectKeyFromObject(gm), cur); {
	case kerrors.IsNotFound(err):
	case err != nil:
		return fmt.Errorf("cannot read GroupMembership %s: %w", gm.Name, err)
	case cur.UID == gm.UID && meta.IsPaused(cur):
		if _, err := c.unpause(ctx, cur, func(now *v1alpha1.GroupMembership) bool { return meta.IsPaused(now) }); err != nil {
			return err
		}
	}
	c.log.Info("Adoption withdrawn: user no longer a member", "groupMembership", gm.Name, "group", gm.Spec.Group)
	c.rec.Event(gm, plumbingevent.Normal(reasonGroupMembershipAdoptionWithdrawn, actionAdoptMember,
		fmt.Sprintf("adoption withdrawn: user %q is no longer a member of group %q", gm.Spec.Username, gm.Spec.Group)))
	return nil
}
