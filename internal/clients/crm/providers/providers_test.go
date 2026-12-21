package providers

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

func env(vals map[string]string) crm.Env {
	return crm.Env{Prefix: "P_",
		String: func(k, d string) string {
			if v, ok := vals[k]; ok {
				return v
			}
			return d
		},
		Int: func(string, int) int { return 0 }}
}

func TestNames(t *testing.T) {
	if got := strings.Join(Names(), ","); got != "hubspot" {
		t.Fatalf("providers: %s", got)
	}
}

func TestNewHubSpot(t *testing.T) {
	p, missing, err := New("hubspot", env(map[string]string{
		"P_CRM_HUBSPOT_PORTAL_ID": "1", "P_CRM_HUBSPOT_FORM_GUID": "form-1", "P_CRM_HUBSPOT_FORMS_URL": "https://forms.example.com",
		"P_CRM_HUBSPOT_PROCESSING_CONSENT_TEXT": "I agree", "P_CRM_HUBSPOT_TOKEN_FILE": "/var/run/token",
	}))
	if err != nil || len(missing) != 0 || p == nil || p.Name() != "hubspot" {
		t.Fatalf("%v %v %v", p, missing, err)
	}
}

func TestNewReportsWhatIsMissing(t *testing.T) {
	_, missing, err := New("hubspot", env(nil))
	if err != nil || len(missing) != 5 {
		t.Fatalf("%v %v", missing, err)
	}
}

func TestNewRefusesAnUnknownProvider(t *testing.T) {
	_, _, err := New("other", env(nil))
	if err == nil || !strings.Contains(err.Error(), `"other"`) || !strings.Contains(err.Error(), "hubspot") {
		t.Fatalf("got %v", err)
	}
}
