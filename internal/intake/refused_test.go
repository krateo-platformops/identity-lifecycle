package intake

import (
	"net/http"
	"strings"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// A name a list refuses is answered as a reserved one on both routes, and nothing is filed.
func TestListedNamesAreReserved(t *testing.T) {
	f := newFixture(t)
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	f.srv.cfg.Rules = platformRules{refused: naming.Refused{Prefixes: []string{"t-"}, Parts: []string{"-t-"}}}
	tok := testToken('R')
	for _, name := range []string{"t-ray", "max-t-meier", "anna--t"} {
		for _, path := range []string{PathChecks, PathSubmit} {
			w := f.post(path, linkBody(tok, name), nil)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"rule":"reserved"`) {
				t.Fatalf("%s %q: got %d %s", path, name, w.Code, w.Body.String())
			}
		}
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("a refused name filed %d ticket(s)", n)
	}
	for _, name := range []string{"max-tavern", "cut-met"} {
		if w := f.post(PathChecks, linkBody(tok, name), nil); w.Code == http.StatusBadRequest {
			t.Fatalf("%q: got %d %s", name, w.Code, w.Body.String())
		}
	}
}
