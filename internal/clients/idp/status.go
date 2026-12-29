package idp

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// ErrAdminAPIRefusesToken is a 401 of the admin API. The token was issued a moment before,
// so the client's id and secret are right: what is missing is the scope.
var ErrAdminAPIRefusesToken error = errortext.New("the token was issued, but the admin API refuses it: from Keycloak 26.8.2 on the client needs kc-admin-api among its default client scopes")

// unexpectedStatus is an answer of the admin API that is not the one asked for.
func unexpectedStatus(code int) error {
	// The code and its standard name are the whole public text: a number and a word of the HTTP standard.
	public := fmt.Sprintf("unexpected status %d %s", code, http.StatusText(code))
	if code == http.StatusUnauthorized {
		return errortext.NewError(public+": "+ErrAdminAPIRefusesToken.Error(), fmt.Errorf("%s: %w", public, ErrAdminAPIRefusesToken))
	}
	return errortext.NewError(public, errors.New(public))
}
