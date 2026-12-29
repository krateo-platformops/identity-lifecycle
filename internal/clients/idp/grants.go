package idp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// ClientGrants implements Gateway:
//
//	GET /admin/realms/{realm}/users?username={username}&exact=true
//	GET /admin/realms/{realm}/users/{id}/consents
//
// Keycloak lists a client there when the user consented to it, and also when
// it only holds an offline session (a client that asks for no consent, such as
// the IDE client). Measured on 26.6.3, on a disabled account too, with
// realm-management view-users.
func (k *Keycloak) ClientGrants(ctx context.Context, username string) ([]string, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil || usr == nil {
		return nil, err
	}
	var consents []struct {
		ClientID string `json:"clientId"`
	}
	if err := k.getJSON(ctx, tok, k.consentsURI(usr.ID), &consents); err != nil {
		return nil, errortext.With(err, "keycloak: list client grants of the user")
	}
	out := make([]string, 0, len(consents))
	for _, c := range consents {
		if c.ClientID != "" {
			out = append(out, c.ClientID)
		}
	}
	sort.Strings(out)
	return out, nil
}

// RevokeClientGrant implements Gateway:
//
//	DELETE /admin/realms/{realm}/users/{id}/consents/{clientId}
//
// 204 when it revoked the consent or ended an offline session, 404 when there
// was neither (measured on 26.6.3, with realm-management manage-users).
func (k *Keycloak) RevokeClientGrant(ctx context.Context, username, clientID string) (Write, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return Write{}, err
	}
	if usr == nil {
		return Write{}, nil // no account, no grant
	}
	w, err := k.do(ctx, tok, http.MethodDelete, k.consentsURI(usr.ID)+"/"+url.PathEscape(clientID))
	if err != nil {
		return w, err
	}
	if w.Status >= 300 && w.Status != http.StatusNotFound {
		return w, errortext.With(unexpectedStatus(w.Status), "keycloak: revoke a client grant of the user")
	}
	return w, nil
}

func (k *Keycloak) consentsURI(userID string) string {
	return fmt.Sprintf("%s/admin/realms/%s/users/%s/consents", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(userID))
}
