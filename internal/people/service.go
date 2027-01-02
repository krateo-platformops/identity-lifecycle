package people

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/usernames"
	authorizationv1 "k8s.io/api/authorization/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// The codes of the gates in front of a change. Those of the guards are in refusal.go.
const (
	CodeNotSignedIn    = "not_signed_in"
	CodeOrigin         = "origin_not_allowed"
	CodeHumanRequired  = "human_required"
	CodeStepUp         = "step_up_required"
	CodeGroupNames     = "group_names_not_full"
	CodeTooMany        = "too_many_requests"
	CodeBadRequest     = "bad_request"
	CodeNotConfigured  = "not_configured"
	resourceGroup      = "identity.krateo.io"
	resourcePeople     = "people"
	protectedFor       = time.Minute
	refusedReadsAnHour = 10
	// A settled answer whose a platform username is, is kept this long: an open page reads the person again and again.
	holderKept = time.Minute
	// holdersMax bounds how many of them are kept.
	holdersMax           = 10000
	defaultPage, maxPage = 50, 100
	maxBody              = 4 << 10
	// ActionRead is the action of a refused read.
	ActionRead = "read"
)

// An Entry is one thing to be recorded in the audit trail.
type Entry struct {
	Actor   serve.Identity
	Action  string
	Subject Subject
	// Code of a refusal or a failure; empty for the intent and for a result that went well.
	Code string
	// Err is what made a change fail, for its error type; never written as text.
	Err       error
	Status    int
	Method    string
	Path      string
	RequestID string
}

const resultTimeout = 10 * time.Second

// An Auditor writes the audit trail. Intent comes before the write and must be accepted: its error stops the change.
type Auditor interface {
	Intent(ctx context.Context, e Entry) error
	Result(ctx context.Context, e Entry)
	Refused(ctx context.Context, e Entry)
}

// Settings of the service.
type Settings struct {
	Prefix, Origin, ACR              string
	ReadsPerMinute, ChangesPerMinute int
	// AccessEndsWithin is how many seconds after the account is disabled access can last at most; 0 when no time is known.
	AccessEndsWithin int
	// AccountDeletion: the deletion of an account can be requested here. A request that is open can be withdrawn without it too.
	AccountDeletion bool
	// DeletionDelay is the shortest time, in seconds, the controller leaves between a request and the deletion; 0 when it is not known.
	DeletionDelay int
	// RetiresUsernames: after the deletion the controller has the person's platform username retired.
	RetiresUsernames bool
}

// A NameChecker says whether a username is held on the platform, and whether by the claimant.
type NameChecker interface {
	Check(ctx context.Context, username string, claimant *authn.Claimant) (authn.Verdict, authn.Write, error)
}

// A Service answers the page of the people.
type Service struct {
	Settings Settings
	Guard    *Guard
	Tokens   serve.TokenChecker
	// Names says whose a platform username is, for the reading of one person only: a list would ask once per row.
	Names NameChecker
	// Version is the program's version, served as the OpenAPI document's info.version.
	Version string
	// Allowed asks the cluster whether this person may do this to the resource "people".
	Allowed func(ctx context.Context, id serve.Identity, what authorizationv1.ResourceAttributes) (bool, error)
	Audit   Auditor
	Log     *slog.Logger
	Now     func() time.Time
	// ChangeTimeout bounds one change from the first read to the write; 0 is 45 seconds.
	ChangeTimeout time.Duration
	// HolderTimeout bounds the question whose a platform username is; 0 is 2 seconds.
	HolderTimeout time.Duration

	once                       sync.Once
	reads, writes, readRecords *serve.Limiter
	docs                       *serve.Limiter // the OpenAPI document's own: reading it takes nothing from a person's reads

	mu          sync.Mutex
	protected   Protected
	protectedAt time.Time
	lastRead    map[string]time.Time
	holders     map[string]heldName // by account id
	// resolving is held by whoever resolves the protected accounts; the others wait for the answer.
	resolving chan struct{}
}

// heldName is a settled answer of authn: whose name is, for one account.
type heldName struct {
	name, holder string
	at           time.Time
}

func (s *Service) init() {
	s.once.Do(func() {
		if s.Now == nil {
			s.Now = time.Now
		}
		if s.Log == nil {
			s.Log = slog.Default()
		}
		s.docs = serve.NewLimiter(s.Settings.ReadsPerMinute, s.Now)
		s.reads = serve.NewLimiter(s.Settings.ReadsPerMinute, s.Now)
		s.writes = serve.NewLimiter(s.Settings.ChangesPerMinute, s.Now)
		s.readRecords = serve.NewWindowLimiter(refusedReadsAnHour, time.Hour, s.Now)
		s.lastRead = map[string]time.Time{}
		s.holders = map[string]heldName{}
		s.resolving = make(chan struct{}, 1)
	})
}

// Handler routes the service under Settings.Prefix.
func (s *Service) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	p := strings.TrimSuffix(s.Settings.Prefix, "/")
	if p == "" {
		return mux
	}
	s.register(mux, p)
	return mux
}

// A router takes the service's routes: the mux, and in a test what reads them.
type router interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// register is every route of the service, under p. openapi.json describes them, and a test compares the two.
func (s *Service) register(mux router, p string) {
	// An account id is never the document's name, so the path is nobody's.
	mux.HandleFunc("GET "+p+OpenAPIName, s.openAPI(p))
	mux.HandleFunc("GET "+p, s.read("list", s.list))
	mux.HandleFunc("GET "+p+"/{id}", s.read("get", s.detail))
	mux.HandleFunc("POST "+p+"/{id}/deactivate", s.mutate(record.ActionDeactivate))
	mux.HandleFunc("POST "+p+"/{id}/reactivate", s.mutate(record.ActionReactivate))
	if s.Settings.AccountDeletion {
		mux.HandleFunc("POST "+p+"/{id}/request-deletion", s.mutate(record.ActionRequestDeletion))
	}
	// Always: whoever switches the deletion off must still be able to stop one that is open.
	mux.HandleFunc("POST "+p+"/{id}/withdraw-deletion", s.mutate(record.ActionWithdrawDeletion))
}

var statusReasons = map[int]string{
	400: "BadRequest", 401: "Unauthorized", 403: "Forbidden", 404: "NotFound", 409: "Conflict",
	429: "TooManyRequests", 501: "NotImplemented", 503: "ServiceUnavailable",
}

var gateStatuses = map[string]int{
	CodeNotSignedIn: 401, CodeOrigin: 403, CodeHumanRequired: 403, CodeStepUp: 403, CodeGroupNames: 403,
	CodeNotAdministrator: 403, CodeTooMany: 429, CodeBadRequest: 400, CodeNotConfigured: 501, CodeProviderDown: 503,
	CodePersonNotFound: 404,
}

// refused is a refusal on the way to being written.
type refused struct {
	*Refusal
	status  int
	message string // only the step-up marker has one of its own
}

func gate(code, sentence string) *refused {
	return &refused{Refusal: &Refusal{Code: code, Sentence: sentence}, status: gateStatuses[code]}
}

func (r *refused) write(w http.ResponseWriter) {
	msg := r.message
	if msg == "" {
		msg = r.Code + ": " + r.Sentence
	}
	retry, cause := 0, serve.Cause{Reason: r.Code, Message: r.Sentence}
	if r.RetryAfter > 0 {
		retry = int(r.RetryAfter.Seconds()) + 1
	}
	if r.Code == CodeOutcomeUnknown {
		// As the groups service says it. No Retry-After: nobody knows whether the change was made, so a time to try again is wrong advice.
		retry, cause = 0, serve.Cause{Reason: "OutcomeUnknown", Message: "the outcome of the change is unknown"}
	}
	serve.Failure(r.status, statusReasons[r.status], msg, serve.StatusDetails{Kind: resourcePeople, Causes: []serve.Cause{cause}}).Write(w, retry)
}

func (s *Service) authenticate(r *http.Request, change bool) (serve.Identity, *refused) {
	tok := serve.Bearer(r)
	if tok == "" {
		return serve.Identity{}, gate(CodeNotSignedIn, "sign in first")
	}
	id, err := s.Tokens.Check(tok, change)
	switch {
	case err == nil:
		return id, nil
	case errors.Is(err, serve.ErrKeysUnavailable):
		x := gate(CodeProviderDown, "the sign-in service's keys cannot be read right now")
		x.RetryAfter = 5 * time.Second
		return serve.Identity{}, x
	case errors.Is(err, serve.ErrNotHuman):
		return id, gate(CodeHumanRequired, "only a person can do this")
	case errors.Is(err, serve.ErrNotForUs) && change:
		return id, s.stepUp()
	}
	return id, gate(CodeNotSignedIn, "sign in again")
}

func (s *Service) stepUp() *refused {
	x := gate(CodeStepUp, "a fresh second factor is needed")
	x.message = "krateo:step-up-required acr=" + s.Settings.ACR + " capability=identity.people.change; Ending or restoring access needs a fresh second factor"
	return x
}

// changeRequest is the body of a change: what was shown to whoever asks.
type changeRequest struct {
	Username   string `json:"username"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}

// rightOf is the subresource of people on which an action needs create. To withdraw a deletion takes the right to end access: it is
// there whether the deletion is switched on or not.
func rightOf(action string) string {
	if action == record.ActionWithdrawDeletion {
		return record.ActionDeactivate
	}
	return action
}

func (s *Service) may(ctx context.Context, id serve.Identity, verb, sub string) *refused {
	ok, err := s.Allowed(ctx, id, authorizationv1.ResourceAttributes{Group: resourceGroup, Resource: resourcePeople, Verb: verb, Subresource: sub})
	if err != nil {
		s.Log.Warn("people: the rights cannot be read", "error", err.Error())
		x := gate(CodeProviderDown, "your rights cannot be read right now")
		x.RetryAfter = 5 * time.Second
		return x
	}
	if !ok {
		return gate(CodeNotAdministrator, sentences[CodeNotAdministrator])
	}
	return nil
}

// refuse logs, records and writes a refusal.
func (s *Service) refuse(w http.ResponseWriter, r *http.Request, id serve.Identity, action string, subject Subject, x *refused) {
	rid := audit.NewRequestID()
	cause := ""
	if x.Cause != nil {
		cause = x.Cause.Error()
	}
	s.Log.Info("people: refused", "code", x.Code, "method", r.Method, "requestID", rid, "cause", cause)
	wanted := id.Username != "" && x.Code != CodeTooMany && x.Code != CodeBadRequest && x.Code != CodePersonNotFound
	if wanted && action == ActionRead {
		if wanted, _ = s.readRecords.Allow(id.Username); !wanted {
			s.Log.Warn("people: a refused read is not recorded: the hour's records for this person are used up")
		}
	}
	// Before the person was looked up, only the address says whom it was about.
	if subject.ID == "" {
		subject.ID = accountIDOf(r.PathValue("id"))
	}
	if wanted && s.Audit != nil {
		s.Audit.Refused(r.Context(), Entry{Actor: id, Action: action, Subject: subject, Code: x.Code, Status: x.status,
			Method: r.Method, Path: r.URL.Path, RequestID: rid})
	}
	x.write(w)
}

func (s *Service) read(verb string, h func(w http.ResponseWriter, r *http.Request, id serve.Identity) *refused) http.HandlerFunc {
	s.init()
	return s.readWith(s.reads, verb, h)
}

// readWith is read with the given limiter.
func (s *Service) readWith(reads *serve.Limiter, verb string, h func(w http.ResponseWriter, r *http.Request, id serve.Identity) *refused) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, x := s.authenticate(r, false)
		if x == nil {
			if ok, retry := reads.Allow(id.Username); !ok {
				x = gate(CodeTooMany, "slow down")
				x.RetryAfter = time.Duration(retry) * time.Second
			}
		}
		if x == nil {
			x = s.may(r.Context(), id, verb, "")
		}
		if x == nil {
			x = h(w, r, id)
		}
		if x != nil {
			s.refuse(w, r, id, ActionRead, Subject{}, x)
		}
	}
}

type missing struct {
	What    string `json:"what"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type blocked struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type row struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	// PlatformUsername is the username authn makes of Username. It does not say that the name is this account's.
	PlatformUsername string     `json:"platformUsername"`
	DisplayName      string     `json:"displayName"`
	State            string     `json:"state"`
	StateText        string     `json:"stateText"`
	Kind             string     `json:"kind"`
	EndsAtLatest     *time.Time `json:"endsAtLatest,omitempty"`
	NeedsPerson      *bool      `json:"needsPerson,omitempty"`
	// Code is change.code of the reading of one person; absent when nothing is under way.
	Code string `json:"code,omitempty"`
	// AccountDeletion as in the reading of one person.
	AccountDeletion *record.Deletion `json:"accountDeletion,omitempty"`
}

type page struct {
	Items    []row     `json:"items"`
	Next     string    `json:"next,omitempty"`
	Complete bool      `json:"complete"`
	Missing  []missing `json:"missing"`
	Can      struct {
		Deactivate bool `json:"deactivate"`
		Reactivate bool `json:"reactivate"`
		// Both are there where the deletion of accounts is switched on, also when nothing can be changed, and where it is off while
		// the record of somebody has a request: then the first is false.
		RequestDeletion  *bool `json:"requestDeletion,omitempty"`
		WithdrawDeletion *bool `json:"withdrawDeletion,omitempty"`
	} `json:"can"`
	Blocked          *blocked `json:"blocked,omitempty"`
	AccessEndsWithin int      `json:"accessEndsWithinSeconds,omitempty"`
}

// standing is what holds for the person who reads, whoever they look at.
type standing struct {
	blocked   *blocked
	callerIDs []string
	admins    []provider.Account
	protected Protected
	known     bool // protected was read
}

// provider is the identity provider for what is shown. The guards of a change ask theirs directly.
func (s *Service) provider() provider.Provider { return budgeted{s.Guard.Provider} }

// stand reads what decides whether anything can be changed. It asks authn nothing: that is done at a change.
func (s *Service) stand(ctx context.Context, id serve.Identity) standing {
	var st standing
	var err error
	if st.protected, err = s.protectedNow(ctx); err != nil {
		s.Log.Warn("people: the protected accounts cannot be resolved", "error", err.Error())
		r := unread(unknownProtected, err)
		st.blocked = &blocked{r.Code, r.Sentence}
	} else {
		st.known = true
	}
	if st.admins, err = readAdministrators(ctx, s.provider(), s.Guard.Config); err != nil {
		s.Log.Warn("people: the administrators cannot be read", "error", err.Error())
		r := unread(unknownCount, err)
		st.blocked = &blocked{r.Code, r.Sentence}
		return st
	}
	for _, a := range st.admins {
		if a.Enabled && usernames.Normalize(a.Username) == id.Username {
			st.callerIDs = append(st.callerIDs, a.ID)
		}
	}
	if len(st.callerIDs) == 0 {
		st.blocked = &blocked{CodeNotAdministrator, sentences[CodeNotAdministrator]}
	}
	return st
}

// protectedNow is ReadProtected, kept for a minute: for reading only, a change resolves them itself.
func (s *Service) protectedNow(ctx context.Context) (Protected, error) {
	if p, ok := s.protectedKept(); ok {
		return p, nil
	}
	if err := spend(ctx, func(ctx context.Context) error {
		select {
		case s.resolving <- struct{}{}:
			return nil
		case <-ctx.Done():
			return &provider.Unanswered{Err: ctx.Err()}
		}
	}); err != nil {
		return Protected{}, err
	}
	defer func() { <-s.resolving }()
	if p, ok := s.protectedKept(); ok { // resolved while this one waited
		return p, nil
	}
	p, err := ReadProtected(ctx, s.provider(), s.Guard.Config)
	if err != nil {
		return Protected{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.protected, s.protectedAt = p, s.Now()
	return p, nil
}

func (s *Service) protectedKept() (Protected, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.protected, !s.protectedAt.IsZero() && s.Now().Sub(s.protectedAt) < protectedFor
}

// readAt notes a good reading of a person, or gives the last one.
func (s *Service) readAt(id string, good bool) *time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if good {
		if len(s.lastRead) > 10000 {
			clear(s.lastRead)
		}
		s.lastRead[id] = s.Now().UTC().Truncate(time.Second)
	}
	if t, ok := s.lastRead[id]; ok {
		return &t
	}
	return nil
}

func accountOf(a provider.Account) record.Account {
	if a.Enabled {
		return record.AccountEnabled
	}
	return record.AccountDisabled
}

func displayName(a provider.Account) string {
	if n := strings.TrimSpace(a.FirstName + " " + a.LastName); n != "" {
		return n
	}
	return a.Username
}

func (s *Service) row(a provider.Account, id string, st standing, records []record.Record, recordsRead bool, account record.Account) row {
	m := record.Of(records, a.Username, id)
	v := record.StateOf(m, recordsRead, account, s.Now())
	out := row{ID: id, Username: a.Username, PlatformUsername: usernames.Normalize(a.Username), DisplayName: displayName(a), State: v.State, StateText: v.Text, Kind: st.protected.Kind(a),
		AccountDeletion: record.DeletionOf(m)}
	if v.Change != nil {
		out.EndsAtLatest, out.NeedsPerson, out.Code = v.Change.EndsAtLatest, &v.Change.NeedsPerson, v.Change.Code
	}
	return out
}

func (s *Service) list(w http.ResponseWriter, r *http.Request, id serve.Identity) *refused {
	q := r.URL.Query()
	limit := defaultPage
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxPage {
			return gate(CodeBadRequest, "limit is a number from 1 to 100")
		}
		limit = n
	}
	first := 0
	if v := q.Get("after"); v != "" {
		raw, err := base64.RawURLEncoding.DecodeString(v)
		n, err2 := strconv.Atoi(string(raw))
		if err != nil || err2 != nil || n < 0 {
			return gate(CodeBadRequest, "after is the next of an earlier answer")
		}
		first = n
	}
	state, search := q.Get("state"), q.Get("search")
	if (state != "" && state != "deactivated") || len(search) > 255 {
		return gate(CodeBadRequest, "state is deactivated or nothing; search is at most 255 characters")
	}
	ctx := withBudget(r.Context())
	out := page{Items: []row{}, Complete: true, Missing: []missing{}, AccessEndsWithin: s.Settings.AccessEndsWithin}
	records, rerr := s.Guard.Records.List(ctx)
	if rerr != nil {
		s.Log.Warn("people: the records cannot be read", "error", rerr.Error())
		out.Complete, out.Missing = false, append(out.Missing, missing{"records", CodeProviderDown, "records cannot be read right now"})
	}
	accountsDown := func(err error) {
		if !slices.ContainsFunc(out.Missing, func(m missing) bool { return m.What == "accounts" }) {
			s.Log.Warn("people: the accounts cannot be read", "error", err.Error())
			out.Missing = append(out.Missing, missing{"accounts", CodeProviderDown, "accounts cannot be read right now"})
		}
		out.Complete = false
	}
	more := false
	type seen struct {
		provider.Account
		state record.Account
	}
	var shown []seen
	var accounts []provider.Account
	var err error
	if state == "" {
		if accounts, err = s.provider().Search(ctx, search, first, limit+1); err != nil {
			accountsDown(err)
		} else if more = len(accounts) > limit; more {
			accounts = accounts[:limit]
		}
		for _, a := range accounts {
			s.readAt(a.ID, true)
			shown = append(shown, seen{a, accountOf(a)})
		}
	}
	// From the records: the deactivated ones, and, when the accounts cannot be read, whoever they know.
	if state == "deactivated" || err != nil {
		if rerr != nil {
			x := gate(CodeProviderDown, "the records, or both they and the accounts, cannot be read right now")
			x.RetryAfter = 5 * time.Second
			return x
		}
		known := slices.DeleteFunc(slices.Clone(records), func(rec record.Record) bool {
			if state == "deactivated" && rec.State != userlifecyclev1alpha1.StateDeactivated {
				return true
			}
			return !strings.Contains(strings.ToLower(rec.Username), strings.ToLower(search))
		})
		slices.SortFunc(known, func(a, b record.Record) int { return strings.Compare(a.Username, b.Username) })
		known = known[min(first, len(known)):]
		if more = len(known) > limit; more {
			known = known[:limit]
		}
		for _, rec := range known {
			a, aerr := s.provider().ByUsername(ctx, strings.ToLower(rec.Username))
			account := record.AccountUnknown
			switch {
			case aerr == nil:
				account = accountOf(a)
			case errors.Is(aerr, provider.ErrNotFound) && rec.NoAccount:
				continue // there was no account and there is none: nobody to show
			case errors.Is(aerr, provider.ErrNotFound):
				account, a = record.AccountGone, provider.Account{ID: rec.Status.AccountID, Username: rec.Username}
			default:
				accountsDown(aerr)
				a = provider.Account{ID: rec.Status.AccountID, Username: rec.Username}
			}
			shown = append(shown, seen{a, account})
		}
	}
	// After the accounts: when the provider is slow, its time goes first to who is shown, then to what can be changed.
	st := s.stand(ctx, id)
	for _, a := range shown {
		out.Items = append(out.Items, s.row(a.Account, a.ID, st, records, rerr == nil, a.state))
	}
	if more {
		out.Next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(first + limit)))
	}
	out.Blocked = st.blocked
	if st.blocked == nil {
		out.Can.Deactivate = s.may(ctx, id, "create", record.ActionDeactivate) == nil
		out.Can.Reactivate = s.may(ctx, id, "create", record.ActionReactivate) == nil
	}
	may := func(name string, on bool) *bool {
		ok := on && st.blocked == nil && s.may(ctx, id, "create", rightOf(name)) == nil
		return &ok
	}
	if s.Settings.AccountDeletion || slices.ContainsFunc(records, func(r record.Record) bool { return r.DeletionRequested }) {
		out.Can.RequestDeletion = may(record.ActionRequestDeletion, s.Settings.AccountDeletion)
		out.Can.WithdrawDeletion = may(record.ActionWithdrawDeletion, true)
	}
	serve.WriteJSON(w, http.StatusOK, out)
	return nil
}

type lifecycle struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}

type action struct {
	Name    string `json:"name"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	// MessageCode names the message of an allowed action; a refused one has its reason.
	MessageCode string `json:"messageCode,omitempty"`
	// Of an allowed request-deletion only: the shortest time until the deletion, when it is known, and that nobody can use the person's
	// platform username afterwards. The second is never said on a guess.
	DelaySeconds    int  `json:"delaySeconds,omitempty"`
	RetiresUsername bool `json:"retiresUsername,omitempty"`
}

type person struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	// PlatformUsername as in a row of the list.
	PlatformUsername string         `json:"platformUsername"`
	DisplayName      string         `json:"displayName"`
	Kind             string         `json:"kind"`
	Account          string         `json:"account"`
	State            string         `json:"state"`
	StateText        string         `json:"stateText"`
	LastReadAt       *time.Time     `json:"lastReadAt,omitempty"`
	Change           *record.Change `json:"change,omitempty"`
	// AccountDeletion is absent when nothing is requested and nothing is scheduled.
	AccountDeletion  *record.Deletion `json:"accountDeletion,omitempty"`
	Lifecycle        *lifecycle       `json:"lifecycle,omitempty"`
	RequestedBy      string           `json:"requestedBy,omitempty"`
	Actions          []action         `json:"actions"`
	PollAfterSeconds int              `json:"pollAfterSeconds,omitempty"`
	// SignIn is set by the reading of one person only: whether the account has anything to sign in with.
	SignIn string `json:"signIn,omitempty"`
	// PlatformUsernameHolder is set by the reading of one person only: whose PlatformUsername is.
	PlatformUsernameHolder string `json:"platformUsernameHolder,omitempty"`
	// AccessEndsWithin is set by the readings only, as in a page.
	AccessEndsWithin int `json:"accessEndsWithinSeconds,omitempty"`

	// account is the account as read in this request; nil when it could not be.
	account *provider.Account
}

// The words of person.SignIn.
const (
	signInPossible = "possible"
	signInNone     = "none"
	signInUnknown  = "unknown"
)

// signIn says it with the same Possible() the count of administrators uses, and nothing about which way.
func (s *Service) signIn(ctx context.Context, a *provider.Account) string {
	if a == nil {
		return signInUnknown
	}
	how, err := s.provider().SignIn(ctx, *a)
	switch {
	case err != nil:
		s.Log.Warn("people: how the person signs in cannot be read", "error", err.Error())
		return signInUnknown
	case how.Possible():
		return signInPossible
	}
	return signInNone
}

// The words of person.PlatformUsernameHolder.
const (
	nameOfPerson  = "person"
	nameOfAnother = "another"
	nameOfNobody  = "nobody"
	nameUnknown   = "unknown"
)

// holder says whose the platform username of an account is, from an answer that is at most holderKept old. It is
// information for the page: a change asks for itself, and nothing is refused because of this answer.
func (s *Service) holder(ctx context.Context, name, accountID string) string {
	s.mu.Lock()
	h, ok := s.holders[accountID]
	s.mu.Unlock()
	if ok && h.name == name && s.Now().Sub(h.at) < holderKept {
		return h.holder
	}
	at := s.Now()
	who := s.askHolder(ctx, name, accountID)
	if who == nameUnknown {
		return who
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.holders) >= holdersMax {
		clear(s.holders)
	}
	s.holders[accountID] = heldName{name, who, at}
	return who
}

// forgetHolder: after a change the next reading asks again.
func (s *Service) forgetHolder(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.holders, accountID)
}

// askHolder asks authn once, and does not wait long for it.
func (s *Service) askHolder(ctx context.Context, name, accountID string) string {
	if s.Names == nil {
		return nameUnknown
	}
	limit := s.HolderTimeout
	if limit <= 0 {
		limit = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	issuer, err := s.provider().Issuer(ctx)
	if err != nil {
		s.Log.Warn("people: whose a platform username is cannot be asked", "error", err.Error())
		return nameUnknown
	}
	who := s.Guard.claimant(issuer, accountID)
	v, _, err := s.Names.Check(ctx, name, &who)
	if err != nil {
		s.Log.Warn("people: authn does not say whose a platform username is", "error", err.Error())
		return nameUnknown
	}
	switch authn.HolderOf(v) {
	case authn.HolderPerson:
		return nameOfPerson
	case authn.HolderAnother, authn.HolderLocal, authn.HolderRetired:
		return nameOfAnother
	case authn.HolderNobody:
		return nameOfNobody
	}
	return nameUnknown
}

var accountWords = map[record.Account]string{
	record.AccountUnknown: "unknown", record.AccountEnabled: "enabled", record.AccountDisabled: "disabled", record.AccountGone: "gone",
}

// person reads one person by account id.
func (s *Service) person(ctx context.Context, id serve.Identity, accountID string) (person, *refused) {
	records, rerr := s.Guard.Records.List(ctx)
	if rerr != nil {
		s.Log.Warn("people: the records cannot be read", "error", rerr.Error())
	}
	var noted string // the username of a record that noted this account
	if i := slices.IndexFunc(records, func(r record.Record) bool { return r.Status.AccountID == accountID }); i >= 0 {
		noted = records[i].Username
	}
	a, err := s.provider().Account(ctx, accountID)
	account := record.AccountUnknown
	switch {
	case err == nil:
		account = accountOf(a)
	case errors.Is(err, provider.ErrNotFound) && noted != "":
		account, a = record.AccountGone, provider.Account{ID: accountID, Username: noted}
	case errors.Is(err, provider.ErrNotFound):
		return person{}, gate(CodePersonNotFound, sentences[CodePersonNotFound])
	case noted != "":
		s.Log.Warn("people: the account cannot be read", "error", err.Error())
		a = provider.Account{ID: accountID, Username: noted}
	default:
		x := gate(CodeProviderDown, "accounts cannot be read right now")
		x.Cause, x.RetryAfter = err, 5*time.Second
		return person{}, x
	}
	st := s.stand(ctx, id)
	m := record.Of(records, a.Username, accountID)
	v := record.StateOf(m, rerr == nil, account, s.Now())
	out := person{ID: accountID, Username: a.Username, PlatformUsername: usernames.Normalize(a.Username), DisplayName: displayName(a), Kind: st.protected.Kind(a),
		Account: accountWords[account], State: v.State, StateText: v.Text, Change: v.Change,
		AccountDeletion: record.DeletionOf(m), LastReadAt: s.readAt(accountID, err == nil && rerr == nil), Actions: []action{}}
	if err == nil {
		out.account = &a
	}
	if r, ok := m.Own(); ok {
		out.Lifecycle = &lifecycle{Name: r.Name, UID: r.UID, Generation: r.Generation}
		out.RequestedBy = r.RequestedBy
	}
	out.PollAfterSeconds = s.pollAfter(v)
	// A date that is about to be known, a deletion that is being made, and the record that goes after it are worth reading again too.
	if d := out.AccountDeletion; out.PollAfterSeconds == 0 && d != nil &&
		slices.Contains([]string{record.DeletionAsked, record.DeletionDeleting, record.DeletionDeleted}, d.State) {
		out.PollAfterSeconds = 30
	}
	names := []string{record.ActionDeactivate, record.ActionReactivate}
	if s.Settings.AccountDeletion {
		names = append(names, record.ActionRequestDeletion)
	}
	if r, _ := m.Own(); s.Settings.AccountDeletion || r.DeletionRequested {
		names = append(names, record.ActionWithdrawDeletion)
	}
	for _, name := range names {
		if act, offered := s.action(ctx, id, st, name, a, m, records, rerr == nil, account); offered {
			out.Actions = append(out.Actions, act)
		}
	}
	return out, nil
}

// hindrance is what has to be looked up to know it: an account that is never deleted, and the last administrator.
func (s *Service) hindrance(ctx context.Context, name string, a provider.Account, m record.Match, st standing, records []record.Record) *Refusal {
	if name == record.ActionRequestDeletion {
		if r := deletable(ctx, s.provider(), a, m); r != nil {
			return r
		}
	}
	if !endsAccess(name) {
		return nil
	}
	enough, err := enoughRemain(ctx, s.provider(), s.Guard.Config, st.protected, records, st.admins, a.ID)
	switch {
	case err != nil:
		return unread(unknownCount, err)
	case !enough:
		return refuse(CodeLastAdministrator)
	}
	return nil
}

// action says whether an action is offered; one that would change nothing is not.
func (s *Service) action(ctx context.Context, id serve.Identity, st standing, name string, a provider.Account, m record.Match,
	records []record.Record, recordsRead bool, account record.Account) (action, bool) {
	code, sentence := "", ""
	rule, done := Rule(name, m)
	switch {
	case recordsRead && account != record.AccountUnknown && done:
		return action{}, false
	case st.blocked != nil:
		code, sentence = st.blocked.Code, st.blocked.Message
	case !recordsRead:
		code, sentence = CodeProtectionUnknown, unknownRecords
	case account == record.AccountUnknown:
		code = CodeProviderDown
	case account == record.AccountGone:
		code = CodeAccountGone
	case st.protected.Kind(a) == KindServiceAccount:
		code = CodeNotAPerson
	case st.protected.Kind(a) == KindProtected:
		code = CodeAccountProtected
	case slices.Contains(st.callerIDs, a.ID):
		code = CodeOwnAccess
	case rule != "":
		code = rule
	case s.may(ctx, id, "create", rightOf(name)) != nil:
		code = CodeNotAdministrator
	default:
		if r := s.hindrance(ctx, name, a, m, st, records); r != nil {
			code, sentence = r.Code, r.Sentence
		}
	}
	messageCode := ""
	switch {
	case code != "" && sentence == "":
		sentence = sentences[code]
	case code == "" && name == record.ActionReactivate:
		sentence, messageCode = returnKeeps, codeReturnKeeps
	case code == "" && name == record.ActionRequestDeletion:
		sentence, messageCode = requestEnds, codeRequestEnds
	case code == "" && name == record.ActionWithdrawDeletion && m.Records[0].State == userlifecyclev1alpha1.StateDeactivated:
		sentence, messageCode = withdrawKeeps, codeWithdrawKeeps
	}
	out := action{Name: name, Allowed: code == "", Reason: code, Message: sentence, MessageCode: messageCode}
	if out.Allowed && name == record.ActionRequestDeletion {
		out.DelaySeconds = s.Settings.DeletionDelay
	}
	return out, true
}

// pollAfter: how soon it is worth reading again; 0 when nothing is going on.
func (s *Service) pollAfter(v record.View) int {
	switch {
	case v.Change == nil || !v.Change.Running:
		return 0
	case v.Change.Code == record.CodeSessionsRunningOut:
		return 60
	case v.Change.AskedAt != nil && s.Now().Sub(*v.Change.AskedAt) < time.Minute:
		return 5
	}
	return 30
}

func (s *Service) detail(w http.ResponseWriter, r *http.Request, id serve.Identity) *refused {
	ctx := withBudget(r.Context())
	p, x := s.person(ctx, id, r.PathValue("id"))
	if x == nil {
		p.SignIn, p.AccessEndsWithin = s.signIn(ctx, p.account), s.Settings.AccessEndsWithin
		p.PlatformUsernameHolder = s.holder(ctx, p.PlatformUsername, p.ID)
		for i, act := range p.Actions {
			p.Actions[i].RetiresUsername = act.Allowed && act.Name == record.ActionRequestDeletion &&
				s.Settings.RetiresUsernames && p.PlatformUsernameHolder == nameOfPerson
		}
		serve.WriteJSON(w, http.StatusOK, p)
	}
	return x
}

func (s *Service) mutate(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, x := s.authenticate(r, true)
		if x == nil {
			x = s.gates(r, id, name)
		}
		var body changeRequest
		if x == nil {
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
			d.DisallowUnknownFields()
			if err := d.Decode(&body); err != nil || body.Username == "" {
				x = gate(CodeBadRequest, "send the username that was shown, with uid and generation when there was a record")
			}
		}
		if x != nil {
			s.refuse(w, r, id, name, Subject{}, x)
			return
		}
		e := Entry{Actor: id, Action: name, Method: r.Method, Path: r.URL.Path, RequestID: audit.NewRequestID()}
		// A caller who goes away does not leave a change half announced.
		limit := s.ChangeTimeout
		if limit <= 0 {
			limit = 45 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), limit)
		defer cancel()
		notRecorded := errors.New("the audit record was not accepted")
		announced := false
		out, err := s.Guard.Change(ctx, Request{Action: name, Caller: id.Username, ID: r.PathValue("id"),
			Username: body.Username, UID: body.UID, Generation: body.Generation},
			func(ctx context.Context, subject Subject) error {
				e.Subject = subject
				if s.Audit == nil {
					return notRecorded
				}
				if err := s.Audit.Intent(ctx, e); err != nil {
					s.Log.Warn("people: the intent was not recorded", "error", err.Error(), "requestID", e.RequestID)
					// It waits in the queue and may still arrive: a result with outcome failure closes it.
					announced = errors.Is(err, errNotAccepted)
					return notRecorded
				}
				announced = true
				return nil
			})
		s.forgetHolder(r.PathValue("id")) // also when it is not known whether the change was made
		e.Subject = out.Subject
		var ref *Refusal
		switch {
		case errors.As(err, &ref):
			x = &refused{Refusal: ref, status: ref.Status()}
		case err != nil:
			x = gate(CodeProviderDown, "the change cannot be recorded right now; nothing was changed")
			x.Cause, x.RetryAfter = err, 5*time.Second
		}
		if announced {
			e.Status = http.StatusAccepted
			if x != nil {
				e.Code, e.Status, e.Err = x.Code, x.status, x.Cause
			}
			// Its own time: a change that used up its own is the one whose result matters most.
			rctx, done := context.WithTimeout(context.WithoutCancel(r.Context()), resultTimeout)
			s.Audit.Result(rctx, e)
			done()
			if x != nil {
				cause := ""
				if x.Cause != nil {
					cause = x.Cause.Error()
				}
				s.Log.Info("people: not done", "code", x.Code, "requestID", e.RequestID, "cause", cause)
				x.write(w)
				return
			}
		} else if x != nil {
			s.refuse(w, r, id, name, out.Subject, x)
			return
		}
		p, x := s.person(ctx, id, r.PathValue("id"))
		if x != nil {
			// The change is made; only reading it back failed.
			// The kind is the one the guards saw: they change the account of a person and of nobody else.
			p = person{ID: r.PathValue("id"), Username: body.Username, PlatformUsername: usernames.Normalize(body.Username), Kind: KindPerson,
				State: record.StateUnknown, Account: "unknown", Actions: []action{}}
		}
		status := http.StatusOK
		if out.Written {
			status = http.StatusAccepted
		}
		serve.WriteJSON(w, status, p)
	}
}

// gates are what a change passes before the guards see it.
func (s *Service) gates(r *http.Request, id serve.Identity, name string) *refused {
	if s.Settings.Origin == "" || r.Header.Get("Origin") != s.Settings.Origin {
		return gate(CodeOrigin, "changes are only accepted from the portal")
	}
	if ok, retry := s.writes.Allow(id.Username); !ok {
		x := gate(CodeTooMany, "slow down")
		x.RetryAfter = time.Duration(retry) * time.Second
		return x
	}
	// Groups of the provider nest: full names tell two groups with the same last name apart.
	if !serve.FullNames(id.Groups) {
		return gate(CodeGroupNames, `the sign-in must send full group names ("/admins", not "admins")`)
	}
	if x := s.may(r.Context(), id, "create", rightOf(name)); x != nil {
		return x
	}
	if !serve.FreshSecondFactor(id, s.Now()) {
		return s.stepUp()
	}
	return nil
}
