package accessrequest

import (
	"regexp"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The words people read are "account request" and "account", not "access request" or "access". Record texts (audit bodies), kinds, fields,
// addresses and annotations keep their names; this is only about what an email or a notice says.
var oldWords = regexp.MustCompile(`(?i)\baccess\b`)

// links are not words: the route is /request-access/..., and keeps that name.
var links = regexp.MustCompile(`https?://[^\s"'<>]*`)

// saysAccountWords fails when a part of an email carries the old word, or lacks want.
func saysAccountWords(t *testing.T, part, text, want string) {
	t.Helper()
	if want != "" && !strings.Contains(text, want) {
		t.Errorf("%s lacks %q:\n%s", part, want, text)
	}
	if m := oldWords.FindString(links.ReplaceAllString(text, "")); m != "" {
		t.Errorf("%s still says %q:\n%s", part, m, text)
	}
}

func TestConfirmationEmailSaysAccountRequest(t *testing.T) {
	b, err := confirmationBody(24*time.Hour, goodLink)
	if err != nil {
		t.Fatal(err)
	}
	// Text and HTML say the same: the same sentence about the account, and no old word in either.
	for part, text := range map[string]string{"text": b.Text, "HTML": b.HTML} {
		saysAccountWords(t, part, text, "request for a Krateo account for this address")
	}
	// the HTML's title and its heading
	if n := strings.Count(b.HTML, "Confirm your account request"); n != 2 {
		t.Errorf("the HTML says %q %d times, want 2 (title and heading)", "Confirm your account request", n)
	}
	// control: the check finds the old word where it is
	if oldWords.FindString("Confirm your access request") == "" || oldWords.FindString("Confirm your account request") != "" {
		t.Fatal("control: the old-word check is wrong")
	}
}

func TestConfirmationSubjectDefault(t *testing.T) {
	var s ConfirmationSettings
	s.defaults()
	if s.Subject != "Confirm your Krateo account request" {
		t.Fatalf("default subject %q", s.Subject)
	}
	saysAccountWords(t, "subject", s.Subject, "")
}

func TestRepeatNoticesSayAccountRequest(t *testing.T) {
	for name, phase := range map[string]struct{ phase, decision string }{
		"account": {accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved},
		"review":  {accessrequestv1alpha1.PhasePending, accessrequestv1alpha1.DecisionPending},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSubHarness(t, existingRequest(phase.phase, phase.decision))
			h.mustReconcile()
			got := h.mail.all()
			if len(got) != 1 {
				t.Fatalf("want one notice, got %+v", got)
			}
			saysAccountWords(t, "subject", got[0].subject, "")
			saysAccountWords(t, "text", got[0].body, "a new account request for this address")
			saysAccountWords(t, "HTML", got[0].full.HTML, "a new account request for this address")
		})
	}
}
