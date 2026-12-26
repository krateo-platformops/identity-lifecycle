// Command hubspot-live shows, against a REAL HubSpot developer TEST account, what the controller's own HubSpot client code does at
// the retention cleanup: the copy of a request, the cleanup with archive and with erase, a contact that existed before, a
// newsletter subscriber, a person who requests again after an erase, and which rights a token really needs.
//
// It starts only by hand (the workflow_dispatch workflow hubspot-live.yml). It reads the token from the environment
// (HUBSPOT_TEST_TOKEN), never prints it, and refuses to run unless GET /account-info/2026-09/details says accountType
// DEVELOPER_TEST: that check is the first call and nothing else is sent before it. It uses made-up people only, under a
// reserved example domain. At the end it removes everything it created.
//
// Statements it prints are MEASURED (an answer of the account) unless a row says otherwise.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

func main() { os.Exit(run()) }

func run() int {
	token := strings.TrimSpace(os.Getenv("HUBSPOT_TEST_TOKEN"))
	if token == "" {
		fmt.Println("REFUSED: HUBSPOT_TEST_TOKEN is not set")
		return 2
	}
	domain := os.Getenv("HUBSPOT_TEST_DOMAIN")
	if domain == "" {
		domain = "example.com"
	}
	if !allowedDomain(domain) {
		fmt.Println("REFUSED: HUBSPOT_TEST_DOMAIN is not a reserved example or test domain")
		return 2
	}
	apiBase := os.Getenv("HUBSPOT_API_URL")
	if apiBase == "" {
		apiBase = hubspot.DefaultAPIBaseURL
	}
	// The token is sent to this address: only HubSpot's own hosts over https (or a local test server).
	if !allowedBase(apiBase) {
		fmt.Println("REFUSED: HUBSPOT_API_URL is not https on a HubSpot host (or a local test server)")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Minute)
	defer cancel()

	admin := newAPI(apiBase, token)
	// 1. THE GATE. Nothing else is sent before it passes.
	acc, err := checkAccount(ctx, admin)
	if err != nil {
		fmt.Println("REFUSED:", err)
		return 2
	}
	if exp := os.Getenv("HUBSPOT_EXPECT_PORTAL_ID"); exp != "" && exp != strconv.FormatInt(acc.PortalID, 10) {
		fmt.Println("REFUSED: the account is not the one expected (HUBSPOT_EXPECT_PORTAL_ID)")
		return 2
	}
	fmt.Println("account: developer test account, confirmed")

	forms := os.Getenv("HUBSPOT_FORMS_URL")
	if forms == "" {
		forms = formsURL(acc.Hosting)
	}
	if !allowedBase(forms) {
		fmt.Println("REFUSED: HUBSPOT_FORMS_URL is not https on a HubSpot host (or a local test server)")
		return 2
	}
	s := &suite{
		admin: admin, acc: acc, domain: domain, forms: forms, apiBase: apiBase,
		run: strconv.FormatInt(time.Now().Unix()%1000000, 36),
		rep: &report{},
	}
	// Two keys: the set-up key (HUBSPOT_TEST_TOKEN) prepares and tidies up; the product key (HUBSPOT_TEST_TOKEN_PRODUCT) has exactly
	// the rights the documentation demands and is the only one the controller's provider code runs with. There is no default:
	// without a product key the program refuses, so the documented rights are always the ones tested.
	ctrlToken := strings.TrimSpace(os.Getenv("HUBSPOT_TEST_TOKEN_PRODUCT"))
	if ctrlToken == "" {
		fmt.Println("REFUSED: HUBSPOT_TEST_TOKEN_PRODUCT is not set (the key with exactly the documented rights)")
		return 2
	}
	if ctrlToken == token {
		fmt.Println("REFUSED: the product key must not be the set-up key")
		return 2
	}
	s.ctrl = newAPI(apiBase, ctrlToken)
	tf, err := os.CreateTemp("", "hs-token-*")
	if err != nil {
		fmt.Println("cannot create the token file")
		return 1
	}
	defer os.Remove(tf.Name())
	_ = tf.Chmod(0o600)
	_, _ = tf.WriteString(ctrlToken)
	_ = tf.Close()
	s.tokenFile = tf.Name()

	code := 0
	func() {
		// Whatever happens, what was created is removed.
		defer func() {
			if r := recover(); r != nil {
				if r == errBudget {
					s.rep.fail("program", "address budget", fmt.Sprintf("stopped: %d made-up addresses were used and no more are made; the clean-up still runs", addressBudget))
				} else {
					s.rep.fail("program", "panic", "a scenario panicked; the clean-up still runs")
				}
				code = 1
			}
			cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer ccancel()
			s.cleanup(cctx)
		}()
		s.legalBasisDefinition(ctx) // first of all, before any contact is made
		s.sweepLeftovers(ctx)       // what an earlier run that was killed left behind
		if err := s.setup(ctx); err != nil {
			s.rep.fail("setup", "set-up", err.Error())
			code = 1
			return
		}
		// Each section makes its own contacts, so one that fails does not stop the others. The default is the small run.
		on := sectionsFromEnv(os.Getenv("HUBSPOT_LIVE_SECTIONS"))
		s.rep.info("program", "sections", sectionList(on))
		finishCtx := func() {}
		if on["context"] {
			finishCtx = s.scenarioContext(ctx)
		}
		if on["removal"] {
			if !s.scenarioSubscriber(ctx) {
				s.rep.fail("program", "subscriber check", "the controller's check did not report a subscribed contact as subscribed (or its set-up failed): read the rows of its section; the other removal scenarios run on their own set-up")
			}
			s.scenarioNoAnswer(ctx)
			s.scenarioArchive(ctx)
			s.scenarioErase(ctx)
			s.scenarioHandArchived(ctx)
			s.scenarioExisting(ctx)
			s.scenarioDecisions(ctx)
			s.scenarioComeBack(ctx)
		}
		if on["legal"] {
			s.scenarioLegalMatrix(ctx)
		}
		if on["noticeprobes"] {
			s.scenarioNotice(ctx)
			s.scenarioBasisKept(ctx)
		}
		if on["notice"] {
			s.scenarioNoticeFlow(ctx)
		}
		if on["subscribers"] {
			s.scenarioSubscribers(ctx)
		}
		if on["readback"] {
			s.scenarioReadback(ctx)
		}
		if on["freshsubscriber"] {
			s.scenarioFreshSubscriber(ctx)
		}
		if on["marketable"] {
			s.scenarioMarketable(ctx)
		}
		if on["rights"] {
			s.scenarioRights(ctx)
		}
		finishCtx() // the contacts the context cells still wait for
		s.rep.info("program", "made-up addresses used", fmt.Sprintf("%d (every one is erased again by the clean-up)", len(s.emails)))
	}()
	s.reportOut()
	if s.rep.failed() {
		code = 1
	}
	return code
}

// copyRequest does what the controller does before and at the copy: asks whether HubSpot holds the address (and keeps the answer, as
// the controller stores it with the request), then sends the copy of a made-up request with the controller's own code. It returns the
// time the controller takes before the call (Origin.CopiedAt). A failed question means the copy is not sent.
func (s *suite) copyRequest(ctx context.Context, p crm.Provider, email, label string, newsletter bool) (time.Time, error) {
	r := crm.Request{
		Email: email, FirstName: "Live", LastName: label, Company: "Example Co", Country: "IT",
		Username: "live-" + label, UseCase: "live test", ConsentProcessing: true, ConsentNewsletter: newsletter,
	}
	present, err := p.ContactBeforeCopy(ctx, r)
	if err != nil {
		return time.Time{}, err
	}
	if s.before == nil {
		s.before = map[string]string{}
	}
	if _, kept := s.before[email]; !kept { // the first answer stands
		s.before[email] = crm.ContactAbsent
		if present {
			s.before[email] = crm.ContactPresent
		}
	}
	raw := time.Now() // taken before the call, as the controller takes its own
	if s.rawCopyAt == nil {
		s.rawCopyAt = map[string]time.Time{}
	}
	s.rawCopyAt[email] = raw
	_, err = p.CopyRequest(ctx, r)
	// What the controller stores is whole seconds (a metav1.Time): that is what the cleanup is handed.
	return raw.Truncate(time.Second), err
}

// cleanupOf runs the controller's cleanup for a rejected request; cleanupAs for the given decision.
func (s *suite) cleanupOf(ctx context.Context, p crm.Provider, email string, copiedAt time.Time) (string, error) {
	return s.cleanupAs(ctx, p, email, copiedAt, crm.DecisionRejected)
}

func (s *suite) cleanupAs(ctx context.Context, p crm.Provider, email string, copiedAt time.Time, decision string) (string, error) {
	return p.Cleanup(ctx, crm.Request{Email: email}, crm.Origin{Decision: decision, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &copiedAt})
}

func (s *suite) outcomeOf(ctx context.Context, p crm.Provider, email, label string) error {
	now := time.Now()
	_, err := p.RecordOutcome(ctx, crm.Request{Email: email, Username: "live-" + label}, crm.Outcome{Access: crm.AccessApproved, DecidedAt: &now})
	return err
}

// allSections are the sections a run can have; the default is the small run.
var allSections = []string{"context", "removal", "rights", "legal", "noticeprobes", "notice", "subscribers", "readback", "freshsubscriber", "marketable"}

// sectionsFromEnv reads a comma list; empty means the small run (context, removal, rights). An unknown name is ignored.
func sectionsFromEnv(v string) map[string]bool {
	on := map[string]bool{}
	if strings.TrimSpace(v) == "" {
		v = "context,removal,rights"
	}
	for _, n := range strings.Split(v, ",") {
		n = strings.TrimSpace(n)
		for _, k := range allSections {
			if n == k {
				on[k] = true
			}
		}
	}
	return on
}

func sectionList(on map[string]bool) string {
	var l []string
	for _, k := range allSections {
		if on[k] {
			l = append(l, k)
		}
	}
	return strings.Join(l, ", ") + " (HUBSPOT_LIVE_SECTIONS; every address made is counted, the limit is " + fmt.Sprint(addressBudget) + ")"
}
