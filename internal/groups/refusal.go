package groups

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// The codes of a refusal, as in the contract.
const (
	CodeBadRequest       = "bad_request"
	CodeNotSignedIn      = "not_signed_in"
	CodeNotAdministrator = "not_an_administrator"
	CodeSecondFactor     = "second_factor_needed"
	CodeProtected        = "protected_group"
	CodeFromSettings     = "from_installation_settings"
	CodeWrongOrigin      = "wrong_origin"
	CodeNotFound         = "not_found"
	CodePersonNotFound   = "person_not_found"
	CodePersonDisabled   = "person_disabled"
	CodePersonChanged    = "person_changed"
	CodeAlreadyExists    = "already_exists"
	CodeInUse            = "in_use"
	CodePeopleChanged    = "people_changed"
	CodeMembership       = "membership_changed"
	CodeTooManyPeople    = "too_many_people"
	CodeInvalidName      = "invalid_name"
	CodeTooMany          = "too_many_requests"
	CodeUnavailable      = "provider_unavailable"
	CodeOutcomeUnknown   = "outcome_unknown"
	CodeReserved         = "reserved_group"
	CodeFullNames        = "full_names_needed"
	CodeNotConfigured    = "not_configured"
)

// statusOf is the HTTP status and Status.reason of each code.
var statusOf = map[string]struct {
	http   int
	reason string
}{
	CodeBadRequest:       {400, "BadRequest"},
	CodeNotSignedIn:      {401, "Unauthorized"},
	CodeNotAdministrator: {403, "Forbidden"},
	CodeSecondFactor:     {403, "Forbidden"},
	CodeProtected:        {403, "Forbidden"},
	CodeFromSettings:     {403, "Forbidden"},
	CodeWrongOrigin:      {403, "Forbidden"},
	CodeNotFound:         {404, "NotFound"},
	CodePersonNotFound:   {404, "NotFound"},
	CodePersonDisabled:   {409, "Conflict"},
	CodePersonChanged:    {409, "Conflict"},
	CodeAlreadyExists:    {409, "AlreadyExists"},
	CodeInUse:            {409, "Conflict"},
	CodePeopleChanged:    {409, "Conflict"},
	CodeMembership:       {409, "Conflict"},
	CodeTooManyPeople:    {409, "Conflict"},
	CodeInvalidName:      {422, "Invalid"},
	CodeTooMany:          {429, "TooManyRequests"},
	CodeUnavailable:      {503, "ServiceUnavailable"},
	CodeOutcomeUnknown:   {503, "ServiceUnavailable"},
	CodeReserved:         {403, "Forbidden"},
	CodeFullNames:        {403, "Forbidden"},
	CodeNotConfigured:    {501, "NotImplemented"},
}

// A Cause is one entry of a refusal's details.causes.
type Cause struct {
	Reason  string `json:"reason"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// A Refusal is an answer that changed nothing. It is written as a Kubernetes Status, so that the portal's
// backend passes it on unchanged and pages read it like any other refusal.
type Refusal struct {
	Code     string
	Sentence string
	// Name is the group the refusal is about, in details.name.
	Name   string
	Causes []Cause
	// RetryAfter is set for 429 and 503, in seconds.
	RetryAfter int
	// Message overrides "code: sentence": only second_factor_needed does, with the platform's marker.
	Message string
	// unknown: a change was sent and its outcome is not known (recorded as such).
	unknown bool
	// reason: the audit library's closed denial reason for this refusal (set by whoever knows why).
	reason string
	// person, personID: who the change was about, when it could be looked up (for the audit record only).
	person, personID string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Sentence }

// HTTP is the status code of the refusal.
func (r *Refusal) HTTP() int { return statusOf[r.Code].http }

func refuse(code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Sentence: fmt.Sprintf(format, a...)}
}

type statusDetails struct {
	Name   string  `json:"name,omitempty"`
	Kind   string  `json:"kind"`
	Causes []Cause `json:"causes,omitempty"`
}

type statusBody struct {
	Kind       string         `json:"kind"`
	APIVersion string         `json:"apiVersion"`
	Metadata   map[string]any `json:"metadata"`
	Status     string         `json:"status"`
	Code       int            `json:"code"`
	Reason     string         `json:"reason"`
	Message    string         `json:"message"`
	Details    statusDetails  `json:"details"`
}

// Body is the Status the refusal is written as.
func (r *Refusal) Body() statusBody {
	s := statusOf[r.Code]
	msg := r.Message
	if msg == "" {
		msg = r.Code + ": " + r.Sentence
	}
	return statusBody{
		Kind: "Status", APIVersion: "v1", Metadata: map[string]any{},
		Status: "Failure", Code: s.http, Reason: s.reason, Message: msg,
		Details: statusDetails{Name: r.Name, Kind: "groups", Causes: r.Causes},
	}
}

func (r *Refusal) write(w http.ResponseWriter) {
	if r.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(r.RetryAfter))
	}
	if r.Code == CodeNotSignedIn {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeJSON(w, r.HTTP(), r.Body())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// secondFactorMarker is the platform's marker (contract 1.5): the whole message of second_factor_needed.
func secondFactorMarker(acr string) string {
	return "krateo:step-up-required acr=" + acr + " capability=identity.groups.change; Changing groups needs a fresh second factor"
}

func joinSentences(parts ...string) string { return strings.Join(parts, "; ") }
