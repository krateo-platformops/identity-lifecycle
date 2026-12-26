// Package crm is what the AccessRequest controller needs of a CRM, in provider-neutral verbs: copy a
// new request into the CRM, record the outcome of the request on its copy, and clean the copy up
// when retention deletes the request. Everything a CRM-specific (property names, endpoints, the
// rule that tells a contact the copy created from one that existed before, a subscription check)
// lives behind a Provider, in its own package; the controller imports this package and the
// providers factory only.
//
// Krateo is the source of truth; the CRM holds a copy. A Provider never logs a value it handles,
// and its errors carry a status class, never a response body (which can echo personal data) nor
// the token.
package crm

import (
	"context"
	"time"
)

// A Write is the write a call sent: the HTTP method, and the status the CRM answered (0 when it did
// not answer). The zero Write means nothing was sent.
type Write struct {
	Method string
	Status int
}

// Sent reports whether the write reached the wire.
func (w Write) Sent() bool { return w.Method != "" }

// A Request is the request being copied: its own fields, as the CRM's contact is made of them.
type Request struct {
	Email, FirstName, LastName, Company, Country, Phone string
	Username, UseCase                                   string
	ConsentProcessing, ConsentNewsletter                bool
	// ProcessingConsentText and NewsletterConsentText are the texts the requester consented to (the
	// catalog's text for the version the request records). Empty for a request filed before consent
	// versions: the provider then sends its own configured text.
	ProcessingConsentText, NewsletterConsentText string
	// ProcessingKind is what the first tick meant ("notice" or "consent"), from the request's
	// record; empty for a request without one (the tick is then taken as the consent it has always
	// been called).
	ProcessingKind string
	// NewsletterConsentVersion is the id of the newsletter text consented to; empty when there is no
	// newsletter consent or no record.
	NewsletterConsentVersion string
	// InboundContactID is the CRM-side contact the request came from, when it came from the CRM
	// (spec.hubspotContactId, written by the CRM's inbound adapter); empty for a portal request.
	InboundContactID string
}

// The access values an outcome carries.
const (
	AccessApproved = "approved"
	AccessRejected = "rejected"
	AccessActive   = "active"
)

// An Outcome is the state of the request the CRM's copy is brought to.
type Outcome struct {
	// Access is AccessApproved, AccessRejected or AccessActive.
	Access string
	// DecidedAt is when the decision was made; nil when not known.
	DecidedAt *time.Time
	// ContactBeforeCopy is the answer stored before the copy (ContactAbsent, ContactPresent; empty when there is none). A provider
	// that sets a property on a contact only the copy created reads it here.
	ContactBeforeCopy string
}

// The decisions a cleanup is told of (Origin.Decision). A cleanup follows the request's settled decision; anything else is not read
// as a decision.
const (
	DecisionApproved = "approved"
	DecisionRejected = "rejected"
)

// The answers to "did the CRM hold a contact for the address before the copy was sent" (Origin.ContactBeforeCopy).
const (
	ContactAbsent  = "absent"
	ContactPresent = "present"
)

// An Origin is what a cleanup needs to know of how the copy came about.
type Origin struct {
	// Decision is the request's settled decision (DecisionApproved or DecisionRejected); empty when it cannot be read clearly.
	Decision string
	// ContactBeforeCopy is what the CRM held just before the copy was sent, as stored then: ContactAbsent or ContactPresent; empty
	// for a copy sent by a version that did not ask.
	ContactBeforeCopy string
	// Portal reports that the request came from the portal, so that the CRM's contact was created or
	// merged by this controller's own copy.
	Portal bool
	// CopiedAt is when the copy was sent (the controller's own clock, taken before the call); nil
	// when it never was.
	CopiedAt *time.Time
	// ContactID is the CRM's id of the contact an earlier, interrupted attempt of this cleanup found and stored; empty on a first
	// attempt. The contact is then looked up by it and not by the address.
	ContactID string
	// Found, when set, is called with the CRM's id of the contact as soon as it is found and BEFORE anything is changed there, so
	// that the id is stored for a later attempt. An error from it stops the cleanup before any change.
	Found func(ctx context.Context, id string) error
	// Watched, when set, reports whether the contact with this id is already watched until its owner unsubscribes (a request refused
	// earlier kept it for the newsletter): a contact that existed before is then treated like the first time. Set only for a request
	// that was refused; an approved person's contact is never watched.
	Watched func(ctx context.Context, id string) bool
	// CanRecreate reports that the controller can run the erase-and-make-again sequence (a Recreater with its objects): set only for a
	// request that was refused. A provider whose setting erases the contacts it made, and which finds one subscribed, answers
	// ResultMakeAgain instead of keeping it, and the controller runs the sequence.
	CanRecreate bool
}

// The results of a cleanup.
const (
	// ResultArchived: the contact this request's copy created was removed (the CRM's normal, restorable
	// removal, never an irreversible purge).
	ResultArchived = "archived"
	// ResultErased: the contact this request's copy created was removed permanently (the CRM's
	// irreversible purge, which may take time to complete there). Chosen by the provider's setting;
	// the contacts are the same ones ResultArchived applies to.
	ResultErased = "erased"
	// ResultCleared: the contact was kept (it existed before, or it holds a subscription) and the
	// properties the controller wrote were emptied.
	ResultCleared = "cleared"
	// ResultNotFound: the CRM holds no contact: nothing to remove.
	ResultNotFound = "notfound"
	// ResultNotFoundRecoverable: no live contact was found by its address, and the CRM's restorable removal (its recycle bin) cannot be
	// searched by address: a contact removed there, by hand say, may still be restorable. Only a provider whose cleanup removes
	// permanently returns it; nothing was done.
	ResultNotFoundRecoverable = "notfoundrecoverable"
	// ResultKeptSubscriber: the contact is kept only because it holds a newsletter subscription, and it is watched until the person
	// unsubscribes (SubscriberKeeper): the request's own standard fields were emptied where nobody had changed them since, and the
	// properties the controller wrote were emptied. Only a provider with subscriptions returns it, and only when the setting for the
	// request's decision removes contacts.
	ResultKeptSubscriber = "keptsubscriber"
	// ResultMakeAgain: the contact is ours, subscribed to the newsletter, and the setting erases the contacts the copy created: the
	// controller runs the sequence that erases it and makes it again with only a name and the address (Recreater). Never the result of a
	// cleanup: the cleanup's result is ResultRecreated once the sequence is done.
	ResultMakeAgain = "makeagain"
	// ResultRecreated: the contact the copy made was erased and made again with only a name and the address; the person is subscribed.
	ResultRecreated = "recreated"
)

// An UnclearError is the CRM's answer to a question a removal depends on that does not settle it (an
// error, a status the provider does not know, an answer that does not list the asked item). A cleanup
// that gets one removes nothing: the copy stays as it was and the cleanup is tried again later. Never
// read as "no".
type UnclearError struct{ Reason string }

func (e *UnclearError) Error() string { return "the CRM's answer is unclear: " + e.Reason }

// An ActionError is a refusal the cleanup cannot get past by itself: the CRM did not do what was asked and a person has to act
// (Needed says what). The request stays, with the hint in its condition, and the cleanup is tried again.
type ActionError struct{ Needed string }

func (e *ActionError) Error() string { return "the CRM did not remove the contact: " + e.Needed }

// A CopyError is a copy that the provider cannot make: Reason says why, names no person and no address, and goes into the
// request's condition as it is. Nothing reached the CRM and no attempt is recorded: it is returned by Provider.CanCopy, before
// the time of the first attempt is stored.
type CopyError struct{ Reason string }

func (e *CopyError) Error() string { return e.Reason }

// A Provider is a CRM the controller copies requests into.
type Provider interface {
	// Name is the provider's name, as `provider` is set in the values: "hubspot".
	Name() string
	// CanCopy reports, without any call to the CRM, whether the request can be copied as it is (its texts, the provider's settings).
	// A *CopyError says why not. Asked before the time of the first attempt is stored: a copy that cannot be formed is no attempt,
	// and a cleanup reads that time as "this request may have created the contact".
	CanCopy(r Request) error
	// CopyRequest copies a new request into the CRM. Done only on the CRM's acceptance.
	CopyRequest(ctx context.Context, r Request) (Write, error)
	// ContactBeforeCopy reports whether the CRM already holds a contact for the request's address. Asked before the copy is sent; an
	// error means the copy is not sent yet.
	ContactBeforeCopy(ctx context.Context, r Request) (present bool, err error)
	// RecordOutcome brings the request's copy to the outcome. Done only on the CRM's acceptance.
	RecordOutcome(ctx context.Context, r Request, o Outcome) (Write, error)
	// Cleanup removes what the copy left in the CRM, once, when retention deletes the request, and
	// returns what it did (ResultArchived, ResultErased, ResultCleared, ResultNotFound or ResultNotFoundRecoverable). Any error leaves the
	// copy as it was, to be tried again.
	Cleanup(ctx context.Context, r Request, o Origin) (string, error)
	// WriteTimeout is the longest one write or look-up of the provider can take (the most calls it makes, each at its own longest). The
	// controller cancels a call that runs longer, and stops writing to a copy that long before the retention cleanup of it can begin.
	WriteTimeout() time.Duration
	// CopyAddress, OutcomeAddress and CleanupAddress are the endpoints the three calls reach, for the
	// audit records.
	CopyAddress() string
	OutcomeAddress() string
	CleanupAddress() string
}

// The results of the newsletter step (NewsletterProvider.SetNewsletter).
const (
	// NewsletterAlready: the subscription was found subscribed (set earlier, perhaps by an attempt whose answer was lost): nothing was sent.
	NewsletterAlready = "already"
	// NewsletterSet: the subscription was not there and the CRM accepted it.
	NewsletterSet = "set"
	// NewsletterLeftAlone: the person had unsubscribed: the CRM was never asked to subscribe them.
	NewsletterLeftAlone = "leftalone"
)

// A MissingRightError is a refusal that only a person can end: the CRM's token lacks Right. It names the right and never the CRM's own words.
type MissingRightError struct{ Right string }

func (e *MissingRightError) Error() string {
	return "the CRM refused the call: the token lacks the right " + e.Right
}

// A NewsletterProvider is a Provider whose copy of a NOTICE cannot carry the newsletter tick (the CRM refuses a form that has one), so that
// the tick is a step of its own after the copy was accepted. The step is one read and, only when it is needed, one write.
type NewsletterProvider interface {
	// NewsletterStepNeeded reports, without any call, whether the request has a newsletter step: its first tick was a notice, the person
	// ticked the newsletter, and the provider has a subscription to set.
	NewsletterStepNeeded(r Request) bool
	// CanSetNewsletter reports, without any call, whether the step can be formed (the text to record with it is there). A *CopyError
	// says why not.
	CanSetNewsletter(r Request) error
	// SetNewsletter reads the subscription's status first, then writes only when nothing is subscribed or unsubscribed: it returns
	// NewsletterAlready, NewsletterSet or NewsletterLeftAlone. The Write is the write that was sent (the zero Write when none was); a
	// *MissingRightError, an *UnclearError or any other error means nothing is done and the step is tried again later.
	SetNewsletter(ctx context.Context, r Request) (result string, w Write, err error)
	// NewsletterAddress is the endpoint the write reaches, for the audit record.
	NewsletterAddress() string
}

// The answers of SubscriberKeeper.Look, and the results of SubscriberKeeper.Remove that are not a removal.
const (
	// SubscriberSubscribed: still subscribed; look again later.
	SubscriberSubscribed = "subscribed"
	// SubscriberUnsubscribed: the person unsubscribed (the type's status or an opt-out of all mail): the contact may be removed.
	SubscriberUnsubscribed = "unsubscribed"
	// SubscriberBusy: a request of the same person is being handled (its outcome is on the contact): look again later, remove nothing.
	SubscriberBusy = "busy"
	// SubscriberGone: the contact is not there any more (or, for an archive, it is archived): the watching ends.
	SubscriberGone = "gone"
	// SubscriberAdopted: the contact is more than ours now (an approved request, a lifecycle stage beyond lead, a deal): the watching
	// ends for good and nothing is removed.
	SubscriberAdopted = "adopted"
)

// A SubscriberKeeper is a Provider that keeps a contact for the newsletter after a refusal and removes it once the person has
// unsubscribed. The controller keeps one small object per contact (the provider's contact id and the removal to apply, nothing else) and
// asks the provider once a day.
type SubscriberKeeper interface {
	// RemovalFor is the removal ("keep", "archive" or "erase") the provider's settings give a contact for the decision (DecisionApproved,
	// DecisionRejected).
	RemovalFor(decision string) string
	// ContactID is the provider's id of the live contact for the request's address; empty when there is none.
	ContactID(ctx context.Context, r Request) (string, error)
	// Look reads the contact by id and says SubscriberSubscribed, SubscriberUnsubscribed, SubscriberBusy, SubscriberGone or
	// SubscriberAdopted. Anything unclear is an *UnclearError (or another error): the controller removes nothing and looks again later.
	Look(ctx context.Context, id, removal string) (string, error)
	// Remove reads the guard again, then removes the contact by id as the removal says, and returns ResultArchived or ResultErased;
	// SubscriberAdopted, SubscriberBusy or SubscriberGone when the guard stops it (nothing is removed).
	Remove(ctx context.Context, id, removal string) (string, error)
	// SubscriberAddress is the endpoint the calls reach, for the audit records.
	SubscriberAddress() string
}

// Env reads the controller's settings: every provider reads its own keys through it, under Prefix.
type Env struct {
	Prefix string
	String func(key, def string) string
	Int    func(key string, def int) int
}

// A FormRefusedError is the CRM's refusal of the form that makes a contact again (a 4xx: the form may need more than a name and an
// address). The person is missing from the CRM until somebody acts; the controller says so at once.
type FormRefusedError struct{ Status int }

func (e *FormRefusedError) Error() string {
	return "the CRM refused the form that makes the contact again with only a name and the address: the form used must accept these fields alone"
}

// A RecreateContact is a contact as the sequence needs it.
type RecreateContact struct {
	ID string
	// CreatedAt is the CRM's creation time; the zero time when it is absent or unreadable.
	CreatedAt time.Time
	// Archived: found only in the CRM's recycle bin (by id).
	Archived bool
}

// The newsletter subscription as the sequence reads it.
const (
	SubscriptionSubscribed   = "subscribed"
	SubscriptionUnsubscribed = "unsubscribed"
	// SubscriptionNone: the CRM holds no entry (or an unspecified one): never subscribed, or erased with the contact.
	SubscriptionNone = "none"
)

// A Recreater is a Provider that can erase a contact and make it again with only a name and the address. The sequence itself is the
// controller's (it keeps its state in Kubernetes objects); the provider only does single, idempotent steps in the CRM.
type Recreater interface {
	// RecreateReady says why the sequence cannot run now (no subscription type, no token); nil when it can.
	RecreateReady() error
	// RecreateLook says what the contact is, for the sequence only: SubscriberSubscribed (ours and subscribed: the only answer that lets
	// the sequence go on), SubscriberUnsubscribed, SubscriberGone, or SubscriberAdopted (approved or active, a stage that is not ours, a
	// deal: more than ours). The access value "rejected" is this request's own marker and does not stop the sequence. An unclear answer is
	// an *UnclearError.
	RecreateLook(ctx context.Context, id string) (string, error)
	// ContactByID reads a contact by id (a contact in the recycle bin too); nil when there is none.
	ContactByID(ctx context.Context, id string) (*RecreateContact, error)
	// ContactByAddress reads the live contact of the request's address; nil when there is none.
	ContactByAddress(ctx context.Context, r Request) (*RecreateContact, error)
	// SubscriptionOf reads the subscription of the request's address for the newsletter type: SubscriptionSubscribed,
	// SubscriptionUnsubscribed or SubscriptionNone; anything else is an *UnclearError.
	SubscriptionOf(ctx context.Context, r Request) (string, error)
	// EraseContact erases the contact permanently, by id.
	EraseContact(ctx context.Context, id string) error
	// MakeAgain submits the form with the first name, last name and address only. A refusal (4xx) is a *FormRefusedError.
	MakeAgain(ctx context.Context, r Request) error
	// Subscribe subscribes the address, but only when it reads NO_ENTRY: never when it is unsubscribed or subscribed. It returns
	// NewsletterSet, NewsletterAlready or NewsletterLeftAlone.
	Subscribe(ctx context.Context, r Request) (string, error)
	// Marketing says whether the contact is a marketing contact: "true", "false" or "unknown" (never an error: it is read to be told).
	Marketing(ctx context.Context, id string) string
}
