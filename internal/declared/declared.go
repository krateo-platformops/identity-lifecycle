// Package declared reads what objects on the cluster declare about who is a member of which group of the identity provider: the
// kinds of keycloak-config-kog and the GroupMemberships. Whatever declares a membership puts it back, so both the groups service and
// the controller that ends a person's access ask here before they take somebody out.
package declared

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

// ListKOG lists the objects of a kind of keycloak-config-kog in every namespace, in the version the cluster serves (looked up through
// the REST mapper, never configured). served is false only when the kind is not served at all; any other discovery or list error is
// an error.
func ListKOG(ctx context.Context, c client.Reader, mapper meta.RESTMapper, group, kind string) (items []unstructured.Unstructured, served bool, err error) {
	m, err := mapper.RESTMapping(schema.GroupKind{Group: group, Kind: kind})
	if err != nil {
		if meta.IsNoMatchError(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("cannot look up %s: %w", kind, err)
	}
	l := &unstructured.UnstructuredList{}
	l.SetGroupVersionKind(m.GroupVersionKind.GroupVersion().WithKind(kind + "List"))
	if err := c.List(ctx, l); err != nil {
		if meta.IsNoMatchError(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("cannot list %s: %w", kind, err)
	}
	return l.Items, true, nil
}

// PathIs: a group as an object names it (a full path, or a bare name) is the group with this full path. A bare name is every group
// with that last part, the safe side.
func PathIs(named, path string) bool {
	if strings.HasPrefix(named, "/") {
		return named == path
	}
	return path[strings.LastIndexByte(path, '/')+1:] == named
}

// GroupIs: the GroupMembership is for the group with this full path. A path is compared whole; a bare name resolved to a path
// (status.groupPath) by that path; one not resolved yet is for every group with that last part.
func GroupIs(g *groupmembershipv1alpha1.GroupMembership, path string) bool {
	if !strings.HasPrefix(g.Spec.Group, "/") && g.Status.GroupPath != "" {
		return g.Status.GroupPath == path
	}
	return PathIs(g.Spec.Group, path)
}

// NamesPerson: the object names its person, and by this name (compared without case: Keycloak stores usernames in lower case). A
// membership by account id whose name the provider has not reported yet names nobody: it never matches an empty username.
func NamesPerson(g *groupmembershipv1alpha1.GroupMembership, username string) bool {
	n := g.DeclaredUsername()
	return n != "" && strings.EqualFold(n, username)
}
