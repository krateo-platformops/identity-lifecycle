package groupmembership

import (
	"context"
	"slices"
	"strings"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accountinvitation"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The origin of a membership: what stands behind the GroupMembership a record
// is about. The annotations on the object are a claim: a claim of an invitation
// or a request counts only after the object it names is read and found to fit. A claim that
// does not hold, or cannot be checked, is not known: never the claimed origin
// and never "direct". The answer is only used for a record; it never changes
// what the controller does with the membership.

// Origin kinds, the values of krateo.audit.membership.origin.
const (
	originInvitation    = "invitation"
	originAccessRequest = "access_request"
	originDirect        = "direct"
)

// originReadTimeout bounds the one read a record costs: a slow apiserver
// delays no membership by more than this, and the origin is then not known.
const originReadTimeout = 3 * time.Second

// origin is a known origin. For an invitation or an access request the
// reference names the object that was read; the name is kept for an invitation
// only (an access request's name is the person's address in its generated
// form).
type origin struct {
	Kind     string
	APIGroup string
	Resource string
	UID      string
	Name     string
}

// originOf returns the origin of the membership, and false when it is not
// known:
//   - a claim (a uid annotation) is verified: the named object must exist with
//     exactly that uid, for the same username, and the membership's group must
//     be one the object asks for (an invitation's groups; the request's group);
//   - an adopted membership, one that claims both an invitation and a request,
//     one that names a request or an invitation without the uid (made before
//     the uid was written), or that cannot be verified (object gone, read
//     refused, kind not served, no controller for it) is not known;
//   - an object with none of those annotations is direct: no version of the
//     controllers made a membership for a request (since 0.13.0) or an
//     invitation (since 0.21.0) without them.
func (e *external) originOf(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership) (origin, bool) {
	a := cr.Annotations
	invUID, reqUID := a[accountinvitation.AnnotationInvitationUID], a[accessrequest.AnnotationAccessRequestUID]
	invName, reqName := a[accountinvitation.AnnotationInvitation], a[accessrequest.AnnotationAccessRequest]
	_, adopted := a[accessrequest.AnnotationAdopted]

	switch {
	case adopted:
		return origin{}, false
	case invUID != "" && reqUID != "", invUID != "" && reqName != "", reqUID != "" && invName != "":
		return origin{}, false
	case invUID != "":
		return e.invitationOrigin(ctx, cr, invName, invUID)
	case reqUID != "":
		return e.requestOrigin(ctx, cr, reqName, reqUID)
	case invName != "" || reqName != "":
		return origin{}, false
	}
	return origin{Kind: originDirect}, true
}

// groupPath is the full path the membership asks for, "" when it has none yet.
func groupPath(cr *groupmembershipv1alpha1.GroupMembership) string {
	for _, p := range []string{cr.Spec.Group, cr.Status.GroupPath} {
		if strings.HasPrefix(p, "/") {
			return p
		}
	}
	return ""
}

func (e *external) invitationOrigin(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, name, uid string) (origin, bool) {
	if name == "" || e.nsReader == nil {
		return origin{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, originReadTimeout)
	defer cancel()
	inv := &accountinvitationv1alpha1.AccountInvitation{}
	if err := e.nsReader.Get(ctx, client.ObjectKey{Namespace: cr.Namespace, Name: name}, inv); err != nil {
		return origin{}, false
	}
	path := groupPath(cr)
	if inv.UID != types.UID(uid) || cr.DeclaredUsername() == "" || inv.Spec.Username != cr.DeclaredUsername() ||
		path == "" || !slices.Contains(inv.Spec.Groups, path) {
		return origin{}, false
	}
	gvk := accountinvitationv1alpha1.AccountInvitationGroupVersionKind
	return origin{Kind: originInvitation, APIGroup: gvk.Group, Resource: accountinvitationv1alpha1.AccountInvitationResource,
		UID: uid, Name: inv.Name}, true
}

func (e *external) requestOrigin(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, name, uid string) (origin, bool) {
	if name == "" || e.nsReader == nil || e.requestGroup == "" {
		return origin{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, originReadTimeout)
	defer cancel()
	req := &accessrequestv1alpha1.AccessRequest{}
	if err := e.nsReader.Get(ctx, client.ObjectKey{Namespace: cr.Namespace, Name: name}, req); err != nil {
		return origin{}, false
	}
	if req.UID != types.UID(uid) || cr.DeclaredUsername() == "" || req.Spec.Username != cr.DeclaredUsername() ||
		groupPath(cr) != e.requestGroup {
		return origin{}, false
	}
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	return origin{Kind: originAccessRequest, APIGroup: gvk.Group, Resource: accessrequestv1alpha1.AccessRequestResource, UID: uid}, true
}
