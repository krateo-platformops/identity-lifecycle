package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The HubSpot copy. Krateo is the source of truth: HubSpot gets
//   - for a portal request, one Forms API submission (the contact is created
//     or updated by HubSpot from it);
//   - on an attributed rejection, on the approval once the user exists, and
//     on the first sign-in, krateo_demo_access (rejected, approved, active)
//     and krateo_demo_decided_at on the contact.
//
// A HubSpot failure never blocks the request: it is recorded, counted in
// status.hubspot.failures, retried on a doubling backoff (NextAttemptAt, which
// the poll interval hook honours), and surfaced as HubSpotSynced=False.

type hubspotStep int

// formSettle is how long a contact update waits after the form submission:
// HubSpot creates the contact from a submission asynchronously.
const formSettle = time.Minute

const (
	hubspotNone hubspotStep = iota
	hubspotForm
	hubspotContact
)

// hubspotNext is the next HubSpot write the request needs, and for a contact
// update the krateo_demo_access value.
func (e *external) hubspotNext(cr *accessrequestv1alpha1.AccessRequest) (hubspotStep, string) {
	if e.hs == nil {
		return hubspotNone, ""
	}
	hs := cr.Status.HubSpot
	if hs == nil {
		hs = &accessrequestv1alpha1.HubSpotStatus{}
	}
	if hs.RetentionDoneAt != nil {
		// The copy was cleaned up by retention: nothing is written to HubSpot for this request again.
		return hubspotNone, ""
	}
	if cr.Spec.Source == accessrequestv1alpha1.SourcePortal && hs.FormSubmittedAt == nil {
		return hubspotForm, ""
	}
	var want string
	switch {
	case !attributed(cr):
	case cr.Spec.Decision == accessrequestv1alpha1.DecisionRejected:
		want = accessrequestv1alpha1.HubSpotAccessRejected
	case cr.Spec.Decision != accessrequestv1alpha1.DecisionApproved:
	case cr.Status.Phase == accessrequestv1alpha1.PhaseOnboarded:
		want = accessrequestv1alpha1.HubSpotAccessActive
	case cr.Status.KeycloakUserID != "":
		want = accessrequestv1alpha1.HubSpotAccessApproved
	}
	if want == "" || want == hs.Access {
		return hubspotNone, ""
	}
	return hubspotContact, want
}

// hubspotDue reports whether a HubSpot write is needed and its backoff has
// elapsed.
func (e *external) hubspotDue(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	step, _ := e.hubspotNext(cr)
	if step == hubspotNone {
		return false
	}
	hs := cr.Status.HubSpot
	return hs == nil || hs.NextAttemptAt == nil || !now.Before(hs.NextAttemptAt.Time)
}

// syncHubSpot sends the HubSpot writes due (a form submission, then a
// contact update), at most two per pass. It never returns an error.
func (e *external) syncHubSpot(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	for i := 0; i < 2; i++ {
		now := e.now()
		if !e.hubspotDue(cr, now) {
			break
		}
		step, access := e.hubspotNext(cr)
		if !e.hubspotWrite(ctx, cr, step, access, now) {
			break
		}
	}
	if cr.Status.HubSpot == nil {
		return
	}
	switch step, _ := e.hubspotNext(cr); {
	case step == hubspotNone:
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeHubSpotSynced, Status: metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonHubSpotSynced,
			Message: "HubSpot holds the request's current state",
		})
	case cr.Status.HubSpot.Failures == 0:
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeHubSpotSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonHubSpotPending,
			Message: "the HubSpot copy is being updated",
		})
	}
}

// hubspotWrite sends one HubSpot write, records it, and persists its result.
// It reports whether the write succeeded.
func (e *external) hubspotWrite(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, step hubspotStep, access string, now time.Time) bool {
	ctx, end := e.span(ctx, "accessrequest.hubspot")
	defer end()

	var (
		w       hubspot.Write
		err     error
		action  string
		verb    string
		address string
		what    string
	)
	switch step {
	case hubspotForm:
		action, verb, address, what = auditActionHubSpotForm, "post", e.hs.FormsAddress(), "form submission"
		w, err = e.hs.SubmitForm(ctx, submission(cr))
	case hubspotContact:
		action, verb, address, what = auditActionHubSpotUpdate, "patch", e.hs.APIAddress(), "contact update"
		var token string
		if token, err = e.hubspotToken(ctx); err == nil {
			w, err = e.hs.UpdateContact(ctx, token, contactRef(cr), contactProperties(access, cr))
		}
	default:
		return false
	}
	e.emitExternal(ctx, cr, action, verb, address, idp.Write(w), err)

	mutate := func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.HubSpot == nil {
			st.HubSpot = &accessrequestv1alpha1.HubSpotStatus{}
		}
		hs := st.HubSpot
		if err != nil {
			hs.Failures++
			hs.NextAttemptAt = &metav1.Time{Time: now.Add(backoff(hs.Failures))}
			return
		}
		at := metav1.Time{Time: now}
		hs.Failures, hs.NextAttemptAt, hs.SyncedAt = 0, nil, &at
		if step == hubspotForm {
			hs.FormSubmittedAt = &at
			hs.NextAttemptAt = &metav1.Time{Time: now.Add(formSettle)}
		} else {
			hs.Access = access
		}
	}
	if err != nil {
		mutate(&cr.Status)
		msg := fmt.Sprintf("HubSpot %s failed", what)
		if w.Status != 0 {
			msg += fmt.Sprintf(" (status %d)", w.Status)
		}
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeHubSpotSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonHubSpotFailed,
			Message: fmt.Sprintf("%s; retried at %s; the request is not blocked", msg,
				cr.Status.HubSpot.NextAttemptAt.UTC().Format(time.RFC3339)),
		})
		e.log.Info("HubSpot write failed; retried on backoff", "write", what, "status", w.Status, "failures", cr.Status.HubSpot.Failures)
		return false
	}
	// A HubSpot write done is persisted at once, so it is not sent twice.
	if perr := e.persist(ctx, cr, mutate); perr != nil {
		e.log.Info("HubSpot write done but not persisted; it may be sent again", "write", what, "error", perr.Error())
		return false
	}
	return true
}

// hubspotToken reads the private-app token from its mounted file. Its value
// is returned to the caller only; errors name the file, never the value.
func (e *external) hubspotToken(context.Context) (string, error) {
	return readHubSpotToken(e.opts.HubSpot)
}

func readHubSpotToken(o *option.HubSpotOptions) (string, error) {
	if o == nil {
		return "", errors.New("hubspot: not configured")
	}
	raw, err := os.ReadFile(o.TokenFile)
	tok := strings.TrimSpace(string(raw))
	if err != nil || tok == "" {
		return "", fmt.Errorf("hubspot: the private-app token file %s is unreadable or empty", o.TokenFile)
	}
	return tok, nil
}

func backoff(failures int32) time.Duration {
	d := hubspotBackoffBase
	for i := int32(1); i < failures && d < hubspotBackoffMax; i++ {
		d *= 2
	}
	if d > hubspotBackoffMax {
		d = hubspotBackoffMax
	}
	return d
}

func submission(cr *accessrequestv1alpha1.AccessRequest) hubspot.Submission {
	s := cr.Spec
	return hubspot.Submission{
		Email: s.Email, FirstName: s.FirstName, LastName: s.LastName, Company: s.Company,
		Country: s.Country, Phone: s.Phone, Username: s.Username, UseCase: s.UseCase,
		ConsentProcessing: s.ConsentProcessing, ConsentNewsletter: s.ConsentNewsletter,
	}
}

func contactRef(cr *accessrequestv1alpha1.AccessRequest) hubspot.ContactRef {
	if cr.Spec.HubSpotContactID != "" {
		return hubspot.ContactRef{ID: cr.Spec.HubSpotContactID}
	}
	return hubspot.ContactRef{Email: cr.Spec.Email}
}

// contactProperties are the properties written on the contact:
// krateo_demo_access, and krateo_demo_decided_at as epoch milliseconds (a
// HubSpot datetime property).
func contactProperties(access string, cr *accessrequestv1alpha1.AccessRequest) map[string]string {
	props := map[string]string{hubspot.PropertyAccess: access, hubspot.PropertyUsername: cr.Spec.Username}
	if cr.Status.DecidedAt != nil {
		props[hubspot.PropertyDecidedAt] = strconv.FormatInt(cr.Status.DecidedAt.UnixMilli(), 10)
	}
	return props
}
