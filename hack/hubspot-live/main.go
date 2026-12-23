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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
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
	fmt.Printf("account: developer test account, portal %d, data hosting %s\n", acc.PortalID, acc.Hosting)

	forms := os.Getenv("HUBSPOT_FORMS_URL")
	if forms == "" {
		forms = formsURL(acc.Hosting)
	}
	s := &suite{
		admin: admin, acc: acc, domain: domain, forms: forms, apiBase: apiBase,
		run: strconv.FormatInt(time.Now().Unix()%1000000, 36),
		rep: &report{},
	}
	ctrlToken := strings.TrimSpace(os.Getenv("HUBSPOT_TEST_TOKEN_CONTROLLER"))
	if ctrlToken == "" {
		ctrlToken = token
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
				s.rep.fail("program", "panic", "a scenario panicked; the clean-up still runs")
				code = 1
			}
			cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer ccancel()
			s.cleanup(cctx)
		}()
		if err := s.setup(ctx); err != nil {
			s.rep.fail("setup", "set-up", err.Error())
			code = 1
			return
		}
		s.scenarioArchive(ctx)
		s.scenarioErase(ctx)
		s.scenarioExisting(ctx)
		s.scenarioSubscriber(ctx)
		s.scenarioComeBack(ctx)
		s.scenarioLegalMatrix(ctx)
		s.scenarioRights(ctx)
	}()
	s.reportOut()
	if s.rep.failed() {
		code = 1
	}
	return code
}

// copyRequest sends the copy of a made-up request with the controller's own code, and returns the time the controller
// takes before the call (Origin.CopiedAt).
func (s *suite) copyRequest(ctx context.Context, p crm.Provider, email, label string, newsletter bool) (time.Time, error) {
	at := time.Now()
	_, err := p.CopyRequest(ctx, crm.Request{
		Email: email, FirstName: "Live", LastName: label, Company: "Example Co", Country: "IT",
		Username: "live-" + label, UseCase: "live test", ConsentProcessing: true, ConsentNewsletter: newsletter,
	})
	return at, err
}

// cleanupOf runs the controller's cleanup for the request.
func (s *suite) cleanupOf(ctx context.Context, p crm.Provider, email string, copiedAt time.Time) (string, error) {
	return p.Cleanup(ctx, crm.Request{Email: email}, crm.Origin{Portal: true, CopiedAt: &copiedAt})
}

func (s *suite) outcomeOf(ctx context.Context, p crm.Provider, email, label string) error {
	now := time.Now()
	_, err := p.RecordOutcome(ctx, crm.Request{Email: email, Username: "live-" + label}, crm.Outcome{Access: crm.AccessApproved, DecidedAt: &now})
	return err
}
