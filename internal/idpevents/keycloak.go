package idpevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// maxBody bounds what one answer of the provider may weigh.
const maxBody = 256 << 20

// tokenLife is how long a token is used before a new one is asked for. A token the provider has already refused is
// replaced at once, whatever its age.
const tokenLife = 30 * time.Second

// StatusError is an answer of the provider that is not 200. It names the status and nothing else of the answer.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	switch e.Code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Sprintf("the identity provider answered status %d: the reader's client needs the roles view-events and view-users of the realm's management client, and the client scope that opens the admin API", e.Code)
	}
	return fmt.Sprintf("the identity provider answered status %d", e.Code)
}

// KeycloakSource is a Source on Keycloak's admin API, for one realm, with the realm's own client.
type KeycloakSource struct {
	KC *idp.Keycloak
	// SecretFile, when set, is read again each time a new token is asked for (every tokenLife): a secret that was
	// changed in the provider and in the file takes effect without restarting the reader. Opts are the settings the
	// client is rebuilt with.
	SecretFile string
	Opts       idp.KeycloakOpts

	mu    sync.Mutex
	tok   string
	tokAt time.Time
}

var _ Source = (*KeycloakSource)(nil)

func (s *KeycloakSource) token(ctx context.Context, fresh bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && s.tok != "" && time.Since(s.tokAt) < tokenLife {
		return s.tok, nil
	}
	s.refreshSecret()
	t, err := s.KC.Token(ctx)
	if err != nil {
		return "", err
	}
	s.tok, s.tokAt = t, time.Now()
	return t, nil
}

// refreshSecret rebuilds the client when the secret file now holds another secret. A file that cannot be read, or is
// empty, leaves the client as it is. The caller holds s.mu.
func (s *KeycloakSource) refreshSecret() {
	if s.SecretFile == "" {
		return
	}
	raw, err := os.ReadFile(s.SecretFile)
	if err != nil {
		return
	}
	sec := strings.TrimSpace(string(raw))
	if sec == "" || sec == s.Opts.ClientSecret {
		return
	}
	s.Opts.ClientSecret = sec
	s.KC = idp.NewKeycloak(s.Opts)
}

// client is the current client of the provider.
func (s *KeycloakSource) client() *idp.Keycloak {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.KC
}

// get reads one resource of the realm's admin API. A 404 is ErrNotFound; any other status that is not 200 is a
// *StatusError. A 401 is tried once more with a new token.
func (s *KeycloakSource) get(ctx context.Context, rel string, out any) error {
	for attempt := 0; ; attempt++ {
		tok, err := s.token(ctx, attempt > 0)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.client().AdminURL()+rel, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		res, err := s.client().HTTPClient().Do(req)
		if err != nil {
			return err
		}
		switch {
		case res.StatusCode == http.StatusUnauthorized && attempt == 0:
			_ = res.Body.Close()
			continue
		case res.StatusCode == http.StatusNotFound:
			_ = res.Body.Close()
			return ErrNotFound
		case res.StatusCode != http.StatusOK:
			_ = res.Body.Close()
			return &StatusError{Code: res.StatusCode}
		}
		err = json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(out)
		_ = res.Body.Close()
		return err
	}
}

// UserEvents implements Source: GET events, oldest first, from a time in epoch milliseconds (both ends of Keycloak's
// date filter take them, inclusive). No type filter: a type the reader does not know is then counted, not unseen.
func (s *KeycloakSource) UserEvents(ctx context.Context, from int64, max int) ([]UserEvent, error) {
	q := url.Values{
		"direction": {"asc"},
		"dateFrom":  {strconv.FormatInt(from, 10)},
		"max":       {strconv.Itoa(max)},
	}
	var out []UserEvent
	if err := s.get(ctx, "/events?"+q.Encode(), &out); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, &StatusError{Code: http.StatusNotFound}
		}
		return nil, err
	}
	return out, nil
}

// Account implements Source: GET users/<id>. This needs the view-users role; the user is a service account when
// the answer names the client it belongs to.
func (s *KeycloakSource) Account(ctx context.Context, id string) (Account, error) {
	var u struct {
		ID                     string `json:"id"`
		Username               string `json:"username"`
		ServiceAccountClientID string `json:"serviceAccountClientId"`
	}
	if err := s.get(ctx, "/users/"+url.PathEscape(id), &u); err != nil {
		return Account{}, err
	}
	if u.ID != id {
		return Account{}, errors.New("the identity provider's answer is about another account")
	}
	return Account{Name: u.Username, Service: u.ServiceAccountClientID != ""}, nil
}
