package people

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

const (
	noticeToken   = "Keycloak refused the service's token"
	noticeAuthn   = "authn's internal port isn't reachable"
	noticeSecrets = "Keycloak shows this client the secrets of other clients"
)

func notices() (*Notices, *bytes.Buffer, *time.Time) {
	b := &bytes.Buffer{}
	now := time.Now()
	return &Notices{Log: slog.New(slog.NewTextHandler(b, nil)), Now: func() time.Time { return now }}, b, &now
}

func refusedToken() error {
	return fmt.Errorf("keycloak: clients: %w", &provider.Unanswered{Err: errors.New("HTTP 401"), TokenRefused: true})
}

func unreachable() error { return &authn.Error{Class: authn.ClassUnavailable, Cause: "Transport"} }

func TestNotices(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		line string
		hint string
	}{
		"refused token":     {refusedToken(), noticeToken, "kc-admin-api"},
		"authn unreachable": {unreachable(), noticeAuthn, "internal.networkPolicy.from"},
		"secrets":           {fmt.Errorf("the service accounts: %w", provider.ErrClientSecrets), noticeSecrets, "26.8.0"},
	} {
		t.Run(name, func(t *testing.T) {
			n, out, now := notices()
			n.Report(c.err)
			n.Report(c.err)
			*now = now.Add(59 * time.Second)
			n.Report(c.err)
			if got := strings.Count(out.String(), c.line); got != 1 || !strings.Contains(out.String(), c.hint) {
				t.Fatalf("%d lines: %s", got, out)
			}
			*now = now.Add(2 * time.Second)
			n.Report(c.err)
			if got := strings.Count(out.String(), c.line); got != 2 {
				t.Errorf("after a minute: %d lines", got)
			}
			for _, other := range []string{noticeToken, noticeAuthn, noticeSecrets} {
				if other != c.line && strings.Contains(out.String(), other) {
					t.Errorf("also %q", other)
				}
			}
		})
	}
}

func TestNoNotice(t *testing.T) {
	n, out, _ := notices()
	for _, err := range []error{
		errors.New("half an answer"), provider.ErrNotFound, &provider.Unanswered{Err: errors.New("HTTP 500")},
		&authn.Error{Class: authn.ClassMisconfigured, Status: 403}, &authn.Error{Class: authn.ClassUnavailable, Status: 503},
	} {
		n.Report(err)
	}
	if out.Len() != 0 {
		t.Error(out)
	}
}

func TestProbeAndWatchReport(t *testing.T) {
	w := newWorld(t)
	n, out, _ := notices()
	n.Probe(context.Background(), w.p, func(context.Context) error { return unreachable() })
	if strings.Count(out.String(), noticeAuthn) != 1 {
		t.Error("the probe:", out)
	}
	n, out, _ = notices()
	w.a.fail["a1"] = unreachable()
	if _, err := n.Watch(w.a).Lookup(context.Background(), w.g.claimant(w.p.IssuerURL, "a1")); err == nil || strings.Count(out.String(), noticeAuthn) != 1 {
		t.Error("a lookup:", err, out)
	}
}
