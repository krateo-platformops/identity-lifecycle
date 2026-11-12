package accessrequest

import (
	"context"
	"encoding/json"
	"fmt"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// listPageSize pages the binding lists of the availability check.
const listPageSize = 500

// clientConfigName is the Secret authn writes for a user on its first sign-in.
func clientConfigName(username string) string { return username + "-clientconfig" }

// unavailable is the strict availability check run on an approval before
// anything is written. It returns why the username is taken, "" when it is
// free:
//   - a Keycloak user has the name;
//   - authn's credential Secret <username>-clientconfig exists, claimed or
//     not (an identity already signed in with the name);
//   - a RoleBinding or ClusterRoleBinding grants the User <username>.
//
// It reads only: it never modifies or deletes a clientconfig Secret (its
// deletion would delete the tenant namespace generated from it), and never
// writes an authn claim. The Secret is read as metadata only, so its data is
// never fetched.
//
// One user is not a conflict: a user carrying this request's UID in
// AttributeAccessRequestUID is the one this request created on an earlier
// pass whose answer was lost (a 201, or a POST that timed out after it
// committed, then no persisted id). Such a user is adopted (its id returned)
// when nothing else holds the name: the binding to the request's UID, never
// to the name, is what makes it the request's own. A realm that does not keep
// the attribute (its user profile must declare it, edit and view admin-only)
// never adopts: the user is then a conflict, as before.
func (e *external) unavailable(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (adopt, why string, err error) {
	username := cr.Spec.Username
	usr, err := e.gw.LookupUser(ctx, username)
	if err != nil {
		return "", "", err
	}
	if usr != nil {
		if !createdBy(usr, cr) {
			return "", fmt.Sprintf("an identity-provider user named %q exists (not created by this request)", username), nil
		}
		adopt = usr.ID
	}

	exists, _, err := e.clientConfig(ctx, username)
	if err != nil {
		return "", "", err
	}
	if exists {
		return "", fmt.Sprintf("Secret %s/%s exists: an identity already holds the name",
			e.opts.ClientConfigNamespace, clientConfigName(username)), nil
	}

	crbs := &rbacv1.ClusterRoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, crbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", "", fmt.Errorf("cannot list ClusterRoleBindings: %w", err)
		}
		for i := range crbs.Items {
			if bindsUser(crbs.Items[i].Subjects, username) {
				return "", fmt.Sprintf("ClusterRoleBinding %s binds the User %q", crbs.Items[i].Name, username), nil
			}
		}
		if cont = crbs.Continue; cont == "" {
			break
		}
	}

	rbs := &rbacv1.RoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, rbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", "", fmt.Errorf("cannot list RoleBindings: %w", err)
		}
		for i := range rbs.Items {
			if bindsUser(rbs.Items[i].Subjects, username) {
				return "", fmt.Sprintf("RoleBinding %s/%s binds the User %q", rbs.Items[i].Namespace, rbs.Items[i].Name, username), nil
			}
		}
		if cont = rbs.Continue; cont == "" {
			break
		}
	}
	return adopt, "", nil
}

// AttributeAccessRequestUID is the user attribute the controller sets at
// creation to the AccessRequest's UID: the binding that lets a later pass
// recognise a user it created when the creation's answer was lost. The
// realm's user profile must declare it, with edit and view for admins only,
// so that no user can set or change it; without it the realm drops the
// attribute and nothing is ever adopted.
const AttributeAccessRequestUID = "krateo-access-request-uid"

// createdBy reports whether the user carries exactly this request's UID.
func createdBy(u *idp.User, cr *accessrequestv1alpha1.AccessRequest) bool {
	v := u.Attributes[AttributeAccessRequestUID]
	return cr.UID != "" && len(v) == 1 && v[0] == string(cr.UID)
}

func bindsUser(subjects []rbacv1.Subject, username string) bool {
	for _, s := range subjects {
		if s.Kind == rbacv1.UserKind && s.Name == username {
			return true
		}
	}
	return false
}

// clientConfig reads the metadata of the user's clientconfig Secret: whether
// it exists, and its annotations.
func (e *external) clientConfig(ctx context.Context, username string) (bool, map[string]string, error) {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	key := client.ObjectKey{Namespace: e.opts.ClientConfigNamespace, Name: clientConfigName(username)}
	if err := e.reader.Get(ctx, key, obj); err != nil {
		if kerrors.IsNotFound(err) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("cannot read Secret %s: %w", key, err)
	}
	return true, obj.GetAnnotations(), nil
}

// signedIn reports whether the user signed in: the clientconfig exists and
// authn's claim on it is this Keycloak user (["oidc", issuer, sub] with sub
// the persisted keycloakUserId, and the configured issuer when one is set).
// other is true when the Secret exists without that claim.
func (e *external) signedIn(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (claimed, other bool, err error) {
	exists, ann, err := e.clientConfig(ctx, cr.Spec.Username)
	if err != nil || !exists {
		return false, false, err
	}
	var claim []string
	if json.Unmarshal([]byte(ann[ClaimAnnotation]), &claim) != nil || len(claim) != 3 {
		return false, true, nil
	}
	if claim[0] != "oidc" || claim[2] != cr.Status.KeycloakUserID ||
		(e.opts.OIDCIssuer != "" && claim[1] != e.opts.OIDCIssuer) {
		return false, true, nil
	}
	return true, false, nil
}
