package accessrequest

import (
	"context"
	"encoding/json"
	"fmt"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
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
func (e *external) unavailable(ctx context.Context, username string) (string, error) {
	id, err := e.gw.LookupUserID(ctx, username)
	if err != nil {
		return "", err
	}
	if id != "" {
		return fmt.Sprintf("an identity-provider user named %q exists", username), nil
	}

	exists, _, err := e.clientConfig(ctx, username)
	if err != nil {
		return "", err
	}
	if exists {
		return fmt.Sprintf("Secret %s/%s exists: an identity already holds the name",
			e.opts.ClientConfigNamespace, clientConfigName(username)), nil
	}

	crbs := &rbacv1.ClusterRoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, crbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", fmt.Errorf("cannot list ClusterRoleBindings: %w", err)
		}
		for i := range crbs.Items {
			if bindsUser(crbs.Items[i].Subjects, username) {
				return fmt.Sprintf("ClusterRoleBinding %s binds the User %q", crbs.Items[i].Name, username), nil
			}
		}
		if cont = crbs.Continue; cont == "" {
			break
		}
	}

	rbs := &rbacv1.RoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, rbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", fmt.Errorf("cannot list RoleBindings: %w", err)
		}
		for i := range rbs.Items {
			if bindsUser(rbs.Items[i].Subjects, username) {
				return fmt.Sprintf("RoleBinding %s/%s binds the User %q", rbs.Items[i].Namespace, rbs.Items[i].Name, username), nil
			}
		}
		if cont = rbs.Continue; cont == "" {
			break
		}
	}
	return "", nil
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
