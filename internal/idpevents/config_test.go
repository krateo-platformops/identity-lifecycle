package idpevents

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func goodEnv() map[string]string {
	return map[string]string{
		EnvPrefix + "REALMS":        `[{"realm":"example","url":"http://keycloak.example.svc:8080","clientId":"reader","secretFile":"/secrets/example/client-secret"}]`,
		EnvPrefix + "POSITION_NAME": "events-position",
		EnvPrefix + "LEASE_NAME":    "events-lease",
		"POD_NAMESPACE":             "example-system",
	}
}

func TestTheDefaultsAreTheDocumentedOnes(t *testing.T) {
	c, err := ConfigFrom(env(goodEnv()))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Settings
	if s.Poll != 30*time.Second || s.Overlap != 5*time.Minute || s.BatchSize != 500 || s.MaxBatchSpan != 30*24*time.Hour ||
		s.MaxAge != 0 || s.BehindAfter != 10*time.Minute || s.FutureGiveUp != time.Hour || s.MaxIDs != 10000 {
		t.Fatalf("%+v", s)
	}
	if c.Listen != ":8092" || c.MetricsListen != ":9092" || c.Namespace != "example-system" {
		t.Fatalf("%+v", c)
	}
}

func TestSeveralRealmsShareTheIdsOfThePosition(t *testing.T) {
	m := goodEnv()
	m[EnvPrefix+"REALMS"] = `[{"realm":"a","url":"http://k","clientId":"c","secretFile":"/s/a"},{"realm":"b","url":"https://k","clientId":"c","secretFile":"/s/b"}]`
	c, err := ConfigFrom(env(m))
	if err != nil || len(c.Realms) != 2 || c.Settings.MaxIDs != 5000 {
		t.Fatalf("%+v %v", c.Settings, err)
	}
}

func TestSettingsThatCannotWorkAreRefusedByName(t *testing.T) {
	for name, tc := range map[string]struct{ key, val, want string }{
		"no realms":  {"REALMS", "", "at least one realm"},
		"not json":   {"REALMS", "nope", "JSON list"},
		"empty list": {"REALMS", "[]", "at least one realm"},
		"bad realm":  {"REALMS", `[{"realm":"a b","url":"http://k","clientId":"c","secretFile":"/s"}]`, "realm"},
		"twice":      {"REALMS", `[{"realm":"a","url":"http://k","clientId":"c","secretFile":"/s"},{"realm":"a","url":"http://k","clientId":"c","secretFile":"/s"}]`, "twice"},
		"no secret":  {"REALMS", `[{"realm":"a","url":"http://k","clientId":"c"}]`, "secretFile"},
		"bad url":    {"REALMS", `[{"realm":"a","url":"ftp://k","clientId":"c","secretFile":"/s"}]`, "url"},
		"poll":       {"POLL", "100ms", "POLL"},
		"poll text":  {"POLL", "soon", "duration"},
		"overlap":    {"OVERLAP", "10s", "OVERLAP"},
		"behind":     {"BEHIND_AFTER", "10s", "BEHIND_AFTER"},
		"batch":      {"BATCH_SIZE", "5000", "BATCH_SIZE"},
		"days":       {"MAX_BATCH_DAYS", "100", "MAX_BATCH_DAYS"},
		"age":        {"MAX_AGE_DAYS", "-1", "MAX_AGE_DAYS"},
		"age text":   {"MAX_AGE_DAYS", "many", "whole number"},
	} {
		m := goodEnv()
		m[EnvPrefix+tc.key] = tc.val
		_, err := ConfigFrom(env(m))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error naming %q", name, err, tc.want)
		}
	}
	m := goodEnv()
	delete(m, "POD_NAMESPACE")
	if _, err := ConfigFrom(env(m)); err == nil {
		t.Error("a missing namespace must be refused")
	}
}

func TestAnErrorNeverRepeatsTheValueItWasGiven(t *testing.T) {
	m := goodEnv()
	m[EnvPrefix+"REALMS"] = `[{"realm":"a","url":"http://user:PLANTED-PASSWORD@k","clientId":"c","secretFile":"/s"}`
	_, err := ConfigFrom(env(m))
	if err == nil || strings.Contains(err.Error(), "PLANTED-PASSWORD") {
		t.Fatalf("got %v", err)
	}
}

func TestOnlyALoopThatHoldsTheLeaseCanBeStuck(t *testing.T) {
	h := &Health{readers: []*RealmReader{{Realm: "one"}, {Realm: "two"}, {Realm: "two", Feed: &AdminFeed{}}}}
	if !h.Alive() {
		t.Fatal("a process waiting for the lease is alive")
	}
	h.SetLeading(true)
	if !h.Alive() {
		t.Fatal("a loop that just started is alive")
	}
	old := time.Now().Add(-stuckAfter - time.Minute)
	h.mu.Lock()
	h.started = old
	h.mu.Unlock()
	if h.Alive() {
		t.Fatal("loops silent for a quarter of an hour are stuck")
	}
	h.Beat("one")
	if h.Alive() {
		t.Fatal("a stuck realm is hidden behind a healthy one")
	}
	h.Beat("two")
	if h.Alive() {
		t.Fatal("a stuck reader of admin events is hidden behind the same realm's other reader")
	}
	h.Beat("two.admin-events")
	if !h.Alive() {
		t.Fatal("a beat of every realm makes it alive")
	}
	h.SetLeading(false)
	h.mu.Lock()
	h.started, h.beats = time.Time{}, nil
	h.mu.Unlock()
	if !h.Alive() {
		t.Fatal("having lost the lease is not a stuck loop: the process stops by itself")
	}
}
