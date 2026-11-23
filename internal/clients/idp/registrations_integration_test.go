//go:build integration

// Live test of NeverEnabled against a disposable Keycloak realm prepared by
// the caller: KC_BASE_URL, KC_REALM, KC_CLIENT_ID, KC_CLIENT_SECRET (a client
// holding realm-management view-events ONLY) and KC_WANT, the comma-separated
// clientIds that must be listed (no others may be).
package idp_test

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

func TestLiveNeverEnabled(t *testing.T) {
	want, ok := os.LookupEnv("KC_WANT")
	if !ok {
		t.Skip("KC_WANT not set; skipping live Keycloak test")
	}
	kc := idp.NewKeycloak(envOrSkip(t))
	// The cutoff is now: the events were just recorded.
	found, err := kc.NeverEnabled(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, r := range found {
		got = append(got, r.ClientID)
		if age := time.Since(r.RegisteredAt); age < 0 || age > time.Hour {
			t.Errorf("registeredAt %s is not a recent time: the event time's unit is wrong", r.RegisteredAt)
		}
	}
	exp := strings.FieldsFunc(want, func(r rune) bool { return r == ',' })
	sort.Strings(got)
	sort.Strings(exp)
	if strings.Join(got, ",") != strings.Join(exp, ",") {
		t.Fatalf("want exactly %v, got %v", exp, got)
	}
	// Nothing is older than 30 minutes: the cutoff is applied.
	if old, err := kc.NeverEnabled(context.Background(), time.Now().Add(-30*time.Minute)); err != nil || len(old) != 0 {
		t.Fatalf("want none older than the cutoff, got %v %v", old, err)
	}
}
