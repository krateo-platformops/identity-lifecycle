package intake

import (
	"encoding/json"
	"net/http"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// Consent versions (accessRequest.consent in the chart's values). With a catalog, a form names the
// id of the text it showed for each consent it sends, and the service, not the form, decides what
// that proves: the id must belong to the version offered now, and the fingerprint and time stored
// are the service's own. Without a catalog none of this exists: a form that names a version is
// refused like any unknown key.
//
// Refusals are 409 with a machine-readable "code" (consent.CodeTextChanged, consent.CodeNotOffered)
// and the fields that caused it; nothing is created.

// proveConsent checks the ticks of f and sets f.Consent, or writes the refusal and returns false.
// The order is fixed: the caller has already answered the static 400, then ConsentTextChanged
// (naming EVERY version that does not fit), then ConsentNotOffered; never two codes. inbound is
// the HubSpot webhook, where the person was shown the text on a page this service does not run,
// and nobody can read a refusal: a newsletter consent that is not offered here is recorded as not
// given by this service, and said so in the log.
func (s *Server) proveConsent(w http.ResponseWriter, f *Fields, inbound bool) bool {
	cat := s.cfg.Consent
	if cat == nil {
		return true
	}
	now := s.now()
	var changed []string
	proc, err := cat.Record(consent.Processing, f.ProcessingConsentVersion, now)
	if err != nil {
		changed = append(changed, "processingConsentVersion")
	}
	rec := &accessrequestv1alpha1.Consent{}
	if proc != nil {
		rec.Processing = *proc
	}
	notOffered := false
	if f.ConsentNewsletter {
		switch {
		case !cat.Offered(consent.Newsletter) && inbound:
			s.log("Intake: newsletter consent not offered here; recorded as not given by this service", "route", "hubspot")
			f.ConsentNewsletter = false
		case !cat.Offered(consent.Newsletter):
			notOffered = true
		default:
			n, err := cat.Record(consent.Newsletter, f.NewsletterConsentVersion, now)
			if err != nil {
				changed = append(changed, "newsletterConsentVersion")
			}
			rec.Newsletter = n
		}
	}
	switch {
	case len(changed) > 0:
		s.log("Intake: consent text refused", "code", consent.CodeTextChanged, "fields", len(changed))
		s.refuseConsent(w, consent.CodeTextChanged, changed...)
		return false
	case notOffered:
		s.log("Intake: newsletter consent refused", "code", consent.CodeNotOffered)
		s.refuseConsent(w, consent.CodeNotOffered, "consentNewsletter")
		return false
	}
	f.Consent = rec
	return true
}

// refuseConsent answers 409 with exactly three fields: error (a sentence), code and fields.
func (s *Server) refuseConsent(w http.ResponseWriter, code string, fields ...string) {
	b, _ := json.Marshal(struct {
		Error  string   `json:"error"`
		Code   string   `json:"code"`
		Fields []string `json:"fields"`
	}{consent.Messages[code], code, fields})
	s.reply(w, http.StatusConflict, append(b, '\n'))
}
