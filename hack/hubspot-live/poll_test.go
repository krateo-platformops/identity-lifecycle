package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPollUntilSaysHowLongEachProbeTook(t *testing.T) {
	calls := [2]int{}
	probes := []func(context.Context) bool{
		func(context.Context) bool { calls[0]++; return calls[0] >= 2 },
		func(context.Context) bool { calls[1]++; return false },
	}
	got := pollUntil(context.Background(), 10*time.Millisecond, 80*time.Millisecond, probes...)
	if got[0] < 10*time.Millisecond || got[0] > time.Second {
		t.Errorf("the probe that says true at the second ask took %s", got[0])
	}
	if got[1] >= 0 {
		t.Errorf("a probe that never says true gave %s, want a negative time", got[1])
	}
	if calls[1] < 3 {
		t.Errorf("the open probe was asked %d times, want it asked until the limit", calls[1])
	}
	// A probe that is true at once is asked once and ends the polling.
	n := 0
	got = pollUntil(context.Background(), time.Hour, time.Hour, func(context.Context) bool { n++; return true })
	if n != 1 || got[0] < 0 {
		t.Errorf("asked %d times, result %s", n, got[0])
	}
}

func TestGoneTextAndTheUnsubscribeAllPath(t *testing.T) {
	if got := goneText(-1, 3*time.Minute); got != "still there after 180 s" {
		t.Errorf("%q", got)
	}
	if got := goneText(12400*time.Millisecond, 3*time.Minute); got != "12 s" {
		t.Errorf("%q", got)
	}
	if got := unsubscribeAllPath("a@example.com"); got != "/communication-preferences/2026-09/statuses/a@example.com/unsubscribe-all?channel=EMAIL" {
		t.Errorf("%q", got)
	}
}

func TestTheFreshSubscriberSectionIsKnownAndOffByDefault(t *testing.T) {
	if !sectionsFromEnv("freshsubscriber")["freshsubscriber"] {
		t.Error("the section is not known")
	}
	if sectionsFromEnv("")["freshsubscriber"] {
		t.Error("the section runs in the small run")
	}
}

func TestTheMarketableSectionIsKnownAndOffByDefault(t *testing.T) {
	if !sectionsFromEnv("marketable")["marketable"] {
		t.Error("the section is not known")
	}
	if sectionsFromEnv("")["marketable"] {
		t.Error("the section runs in the small run")
	}
	if got := propsText(map[string]string{"a": "true"}, []string{"a", "b"}); !strings.Contains(got, `a="true"`) || !strings.Contains(got, "b not returned") {
		t.Errorf("%q", got)
	}
	if !isMarketingProperty("hs_marketable_status", "") || !isMarketingProperty("x", "Marketing contact status") || isMarketingProperty("email", "Email") {
		t.Error("the marketing property is not recognised by its name or label")
	}
}
