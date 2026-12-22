package idp

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrAdminAPIRefusesToken is a 401 of the admin API. The token was issued a moment before,
// so the client's id and secret are right: what is missing is the scope.
var ErrAdminAPIRefusesToken = errors.New("the token was issued, but the admin API refuses it: from Keycloak 26.8.2 on the client needs kc-admin-api among its default client scopes")

// unexpectedStatus is an answer of the admin API that is not the one asked for.
func unexpectedStatus(code int) error {
	err := fmt.Errorf("unexpected status %d %s", code, http.StatusText(code))
	if code == http.StatusUnauthorized {
		return fmt.Errorf("%w: %w", err, ErrAdminAPIRefusesToken)
	}
	return err
}
