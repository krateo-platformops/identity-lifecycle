package idp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
)

// An AccountGroup is a group the account is a direct member of.
type AccountGroup struct {
	// ID is the provider's own id of the group.
	ID string
	// Path is the full name of the group, "/projects/orders".
	Path string
}

// A GroupLeaver reads the groups one account is a direct member of and takes the account out of one of them. Both calls find
// the account by its id, never by its name. It is on no other interface of this package: a gateway that cannot do it does not
// implement it, and the caller says so.
type GroupLeaver interface {
	// AccountGroups returns the groups the account with this id is a direct member of, all of them, sorted by path. An account
	// that does not exist is ErrUserNotFound.
	AccountGroups(ctx context.Context, accountID string) ([]AccountGroup, error)

	// LeaveGroup takes the account with this id out of the group with this id. A membership that is not there is not an error:
	// the Write carries the 404.
	LeaveGroup(ctx context.Context, accountID, groupID string) (Write, error)
}

var _ GroupLeaver = (*Keycloak)(nil)

// AccountGroups implements GroupLeaver, a page at a time until a page is short:
//
//	GET /admin/realms/{realm}/users/{id}/groups?first={n}&max={size}&briefRepresentation=true
//
// Needs the realm-management role view-users. Keycloak lists the direct memberships only.
func (k *Keycloak) AccountGroups(ctx context.Context, accountID string) ([]AccountGroup, error) {
	if accountID == "" {
		return nil, errors.New("keycloak: groups of an account: no account id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	size := k.opts.PageSize
	if size <= 0 {
		size = DefaultMemberPageSize
	}
	var out []AccountGroup
	for first := 0; ; first += size {
		var page []keycloakGroup
		uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/groups?first=%d&max=%d&briefRepresentation=true",
			k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(accountID), first, size)
		if err := k.getJSON(ctx, tok, uri, &page); err != nil {
			if errors.Is(err, errNotFound) {
				return nil, ErrUserNotFound
			}
			return nil, fmt.Errorf("keycloak: groups of the account: %w", err)
		}
		for _, g := range page {
			if g.ID == "" || g.Path == "" {
				return nil, errors.New("keycloak: groups of the account: a group without an id or a path in the answer")
			}
			out = append(out, AccountGroup{ID: g.ID, Path: g.Path})
		}
		if len(page) < size {
			sortGroups(out)
			return out, nil
		}
	}
}

// LeaveGroup implements GroupLeaver:
//
//	DELETE /admin/realms/{realm}/users/{id}/groups/{groupId}
//
// Needs the realm-management role manage-users. 204 when the membership was removed, 404 when there was none (or no such
// account or group).
func (k *Keycloak) LeaveGroup(ctx context.Context, accountID, groupID string) (Write, error) {
	if accountID == "" || groupID == "" {
		return Write{}, errors.New("keycloak: leave a group: no account id or no group id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	w, err := k.do(ctx, tok, http.MethodDelete, fmt.Sprintf("%s/admin/realms/%s/users/%s/groups/%s",
		k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(accountID), url.PathEscape(groupID)))
	if err != nil {
		return w, err
	}
	if w.Status != http.StatusNoContent && w.Status != http.StatusNotFound {
		return w, fmt.Errorf("keycloak: leave a group: %w", unexpectedStatus(w.Status))
	}
	return w, nil
}

func sortGroups(g []AccountGroup) {
	sort.Slice(g, func(i, j int) bool { return g[i].Path < g[j].Path })
}
