package groups

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/propagation"
)

// Settings of the service; every one has a chart value (values.yaml, groups.*).
type Settings struct {
	// Prefix is the route, "/identity/v1/groups". Empty: nothing is routed.
	Prefix string
	// Origin is the portal's address; a change must carry exactly it as its Origin header.
	Origin string
	// ACR is the assurance level the step-up marker asks for.
	ACR string
	// EffectiveWithinSeconds is how long a change may take to reach a person's token (authn's token lifetime).
	EffectiveWithinSeconds int
	// ReadsPerMinute and ChangesPerMinute limit one person; 0 is unlimited.
	ReadsPerMinute, ChangesPerMinute int
	// CountTimeout bounds one count of people; a count that takes longer is left out of the answer.
	CountTimeout time.Duration
	// RateLogWindow is how often the refused requests of one person are summed in one log line; 0 is a minute.
	RateLogWindow time.Duration
	// RefuseDisabled: a disabled person is not added to a group, and a list of people says which are disabled. On with the
	// controller's provider-groups step (userLifecycle.providerGroups), which would take such a person out again.
	RefuseDisabled bool
}

// Service is the groups service.
type Service struct {
	Settings Settings
	Provider Provider
	Tokens   TokenChecker
	Auth     Authorizer
	Cluster  Installation
	Recorder Recorder
	// Order gives the changes of one group their turns; without it no change of a group is made.
	Order     Order
	Protected Protected
	Names     NameRule
	Log       *slog.Logger
	Now       func() time.Time
	// Version is the program's version, served as the OpenAPI document's info.version.
	Version string

	once   sync.Once
	docs   *limiter // the OpenAPI document's own: reading it takes nothing from a person's reads
	reads  *limiter
	writes *limiter
	// readRefusals bounds the records of refused reads: a token that is refused can be sent again and again.
	readRefusals *limiter

	rateMu     sync.Mutex
	refusedN   int
	refusedWho map[string]struct{} // refused requests per person in the current window
}

func (s *Service) init() {
	s.once.Do(func() {
		if s.Now == nil {
			s.Now = time.Now
		}
		if s.Log == nil {
			s.Log = slog.Default()
		}
		if s.Settings.CountTimeout <= 0 {
			s.Settings.CountTimeout = 3 * time.Second
		}
		if s.Names.re == nil {
			s.Names, _ = NewNameRule("")
		}
		s.docs = newLimiter(s.Settings.ReadsPerMinute, s.Now)
		s.reads = newLimiter(s.Settings.ReadsPerMinute, s.Now)
		s.writes = newLimiter(s.Settings.ChangesPerMinute, s.Now)
		s.readRefusals = newWindowLimiter(refusedReadRecords, time.Hour, s.Now)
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
// An id has no dot (ValidID), so the document's path is no group's.
func (s *Service) register(mux router, p string) {
	mux.HandleFunc("GET "+p+OpenAPIName, s.openAPI(p))
	mux.HandleFunc("GET "+p, s.read(RightList, s.list))
	mux.HandleFunc("GET "+p+"/{id}", s.read(RightGet, s.detail))
	mux.HandleFunc("GET "+p+"/{id}/people", s.read(RightListPeople, s.people))
	mux.HandleFunc("POST "+p, s.mutate(ActionCreate, s.create))
	mux.HandleFunc("PATCH "+p+"/{id}", s.mutate(ActionDescribe, s.describe))
	mux.HandleFunc("DELETE "+p+"/{id}", s.mutate(ActionDelete, s.remove))
	mux.HandleFunc("POST "+p+"/{id}/people", s.mutate(ActionJoin, s.addPerson))
	mux.HandleFunc("DELETE "+p+"/{id}/people/{personId}", s.mutate(ActionLeave, s.removePerson))
}

// refusedReadRecords is how many records of refused reads one person and group get in an hour (per replica), as the audit library asks
// of the writer of group.read. Refusals beyond it are logged without a name.
const refusedReadRecords = 10

// RightListPeople: reading the people of a group.
var RightListPeople = Right{verbList, subresPeople}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return strings.TrimSpace(h[len(p):])
	}
	return ""
}

// authenticate verifies the token. The refusal is ready to be written; the identity is set when it is known.
func (s *Service) authenticate(r *http.Request, change bool) (Identity, *Refusal) {
	tok := bearer(r)
	if tok == "" {
		return Identity{}, refuse(CodeNotSignedIn, "sign in first")
	}
	id, err := s.Tokens.Check(tok, change)
	switch {
	case err == nil:
		return id, nil
	case errors.Is(err, ErrKeysUnavailable):
		ref := refuse(CodeUnavailable, "the sign-in service's keys cannot be read right now")
		ref.RetryAfter = 5
		return Identity{}, ref
	default:
		var ref *Refusal
		if change {
			ref = refuse(CodeNotSignedIn, "this token cannot change groups; sign in again and confirm with a second factor")
		} else {
			ref = refuse(CodeNotSignedIn, "sign in again")
		}
		switch {
		case errors.Is(err, ErrNotHuman):
			ref.reason = ReasonHumanRequired // a service's or an agent's token
		case errors.Is(err, ErrNotForUs):
			ref.reason = ReasonStepUpRequired // a person's token that was not made for this service
		}
		return id, ref
	}
}

func (s *Service) unavailable(err error, what string) *Refusal {
	s.Log.Warn("groups: provider or cluster did not answer", "what", what, "error", err.Error())
	ref := refuse(CodeUnavailable, "%s cannot be read right now; nothing was changed", what)
	ref.RetryAfter = 5
	return ref
}

func (s *Service) refusal(w http.ResponseWriter, r *http.Request, id Identity, action, group string, ref *Refusal) {
	if ref.Code == CodeTooMany {
		// No audit record: a flood must not become a flood of records. One counted log line per person and window.
		s.countRefused(id.Username)
		ref.write(w)
		return
	}
	// One record, a result with outcome denied and a reason. Only when there is a reason: an input error before
	// anything was sent (a bad name, an unknown group) leaves no record. A refused read is recorded as group.read, up to
	// refusedReadRecords per person and group in an hour; a read that is answered leaves no record.
	// The audit library has no denial reason for a disabled person: that refusal is recorded without one rather than with a wrong one.
	if reason := reasonOf(ref); s.Recorder != nil && id.Username != "" && (reason != "" || ref.Code == CodePersonDisabled) && s.toRecord(action, id.Username, group) {
		e := Entry{Actor: id, Action: action, Group: group, Person: ref.person, PersonID: ref.personID, Phase: PhaseRefused,
			Code: ref.Code, Reason: reason, Status: ref.HTTP(), Method: r.Method, Path: r.URL.Path, RequestID: audit.NewRequestID()}
		if err := s.Recorder.Record(traced(r), e); err != nil {
			s.Log.Error("groups: a refusal could not be recorded", "code", ref.Code)
		}
	}
	s.Log.Info("groups: refused", "code", ref.Code, "method", r.Method)
	ref.write(w)
}

// toRecord: every refused change is recorded; refused reads are bounded per person and group.
func (s *Service) toRecord(action, user, group string) bool {
	if action != ActionRead {
		return true
	}
	ok, _ := s.readRefusals.allow(user + "\x00" + group)
	if !ok {
		s.Log.Warn("groups: a refused read is not recorded: the hour's records for this person and group are used up")
	}
	return ok
}

// call is what a handler knows about the request.
type call struct {
	ctx  context.Context
	r    *http.Request
	id   Identity
	can  bool // can.change, read handlers only
	allR []Right

	held context.Context // of the turn of this change (inTurn); nil when it has none
	done func()
}

// end gives the turn back, if the call has one.
func (c *call) end() {
	if c.done != nil {
		c.done()
	}
}

// readTimeout bounds what a change reads while it has its turn.
const readTimeout = 30 * time.Second

// inTurn waits until no other change of the group is being made; from then on the call has the turn, until its end. It comes
// before the first read of the group, and after every check that needs none.
func (s *Service) inTurn(c *call, groupID string) *Refusal {
	err := errors.New("no order of changes is set up")
	if s.Order != nil {
		var held context.Context
		var done func()
		if held, done, err = s.Order.Take(c.ctx, groupID); err == nil {
			ctx, cancel := context.WithTimeout(c.ctx, readTimeout)
			stop := context.AfterFunc(held, cancel) // the turn is lost: nothing more is read for it
			c.ctx, c.held, c.done = ctx, held, func() { stop(); cancel(); done() }
			return nil
		}
	}
	s.Log.Warn("groups: a change did not get its turn", "error", err.Error())
	ref := refuse(CodeUnavailable, "another change is still being made, or its end cannot be read right now; nothing was changed")
	ref.RetryAfter = 5
	return ref
}

// read wraps a read handler: token, rights, rate limit.
func (s *Service) read(right Right, h func(w http.ResponseWriter, c *call) *Refusal) http.HandlerFunc {
	s.init()
	return s.readWith(s.reads, right, h)
}

// readWith is read with the given limiter.
func (s *Service) readWith(reads *limiter, right Right, h func(w http.ResponseWriter, c *call) *Refusal) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.init()
		id, ref := s.authenticate(r, false)
		if ref != nil {
			s.refusal(w, r, id, ActionRead, "", ref)
			return
		}
		if ok, retry := reads.allow(id.Username); !ok {
			x := refuse(CodeTooMany, "slow down")
			x.RetryAfter = retry
			s.refusal(w, r, id, ActionRead, "", x)
			return
		}
		allowed, err := s.Auth.Allowed(r.Context(), id, right)
		if err != nil {
			s.refusal(w, r, id, ActionRead, "", s.unavailable(err, "your rights"))
			return
		}
		if !allowed {
			s.refusal(w, r, id, ActionRead, "", refuse(CodeNotAdministrator, "you may not read groups"))
			return
		}
		if ref := h(w, &call{ctx: traced(r), r: r, id: id}); ref != nil {
			s.refusal(w, r, id, ActionRead, ref.Name, ref)
		}
	}
}

// canChange: all five change rights. An error is an error: the page must not say "cannot" for "do not know".
func (s *Service) canChange(ctx context.Context, id Identity) (bool, error) {
	for _, right := range ChangeRights {
		ok, err := s.Auth.Allowed(ctx, id, right)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// A plan is what a change is going to do, once every check has passed.
type plan struct {
	group    string // full name, for the audit record
	person   string // username, for membership changes
	personID string // the provider's id of that person
	// affected: the people who lose the group with a delete (for the audit records).
	affected []Person
	// unchanged: there is nothing to change, so nothing is recorded; exec only answers.
	unchanged bool
	exec      func(ctx context.Context) (status int, body any, err error)
}

// mutate wraps a change: token, origin, rate limit, rights, second factor; then the handler's own checks
// (input, protected, settings, in use); then the allowed record, the change, the result record.
func (s *Service) mutate(action string, h func(c *call) (*plan, *Refusal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.init()
		id, ref := s.authenticate(r, true)
		if ref != nil {
			s.refusal(w, r, id, action, "", ref)
			return
		}
		if s.Settings.Origin == "" || r.Header.Get("Origin") != s.Settings.Origin {
			s.refusal(w, r, id, action, "", refuse(CodeWrongOrigin, "changes are only accepted from the portal"))
			return
		}
		if ok, retry := s.writes.allow(id.Username); !ok {
			x := refuse(CodeTooMany, "slow down")
			x.RetryAfter = retry
			s.refusal(w, r, id, action, "", x)
			return
		}
		if s.Provider.Capabilities().Nested && !fullNames(id.Groups) {
			s.refusal(w, r, id, action, "", refuse(CodeFullNames, "the sign-in must send full group names (\"/admins\", not \"admins\")"))
			return
		}
		for _, right := range rightsOf(action) {
			ok, err := s.Auth.Allowed(r.Context(), id, right)
			if err != nil {
				s.refusal(w, r, id, action, "", s.unavailable(err, "your rights"))
				return
			}
			if !ok {
				s.refusal(w, r, id, action, "", refuse(CodeNotAdministrator, "you may not change groups"))
				return
			}
		}
		if !freshSecondFactor(id, s.Now()) {
			x := refuse(CodeSecondFactor, "a fresh second factor is needed")
			x.Message = secondFactorMarker(s.Settings.ACR)
			s.refusal(w, r, id, action, "", x)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		ctx := traced(r)
		c := &call{ctx: ctx, r: r, id: id}
		defer c.end()
		// The server's own limit for an answer is shorter than what a change may take: without this the change is made and
		// its answer does not arrive.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(changeTimeout)); err != nil {
			s.Log.Warn("groups: the answer to a change keeps the server's time limit", "error", err.Error())
		}
		p, ref := h(c)
		if ref != nil {
			s.refusal(w, r, id, action, ref.Name, ref)
			return
		}
		if p.unchanged {
			status, body, err := p.exec(c.ctx)
			if err != nil {
				s.execRefusal(err, p.group).write(w)
				return
			}
			writeJSON(w, status, body)
			return
		}
		// The intents: one for the change and, for the deletion of a group with people, one membership.leave per person,
		// all with ONE request id. The change is made only when the sink accepted ALL of them.
		entry := Entry{Actor: id, Action: action, Group: p.group, Person: p.person, PersonID: p.personID, Method: r.Method,
			Path: r.URL.Path, RequestID: audit.NewRequestID()}
		intents := []Entry{entry}
		if action == ActionDelete {
			n := len(p.affected)
			entry.MemberCount = &n
			intents[0].MemberCount = &n
			for _, who := range p.affected {
				l := entry
				l.Action, l.Person, l.PersonID, l.MemberCount = ActionLeave, who.Username, who.ID, nil
				intents = append(intents, l)
			}
		}
		for i := range intents {
			intents[i].Phase = PhaseAllowed
		}
		if s.Recorder == nil || s.Recorder.RecordIntents(ctx, intents) != nil {
			if s.Recorder != nil {
				// The intents that were taken must not stay open: a result with outcome failure closes them.
				entry.Phase, entry.Success, entry.Status = PhaseDone, false, http.StatusServiceUnavailable
				s.recordDone(ctx, entry)
			}
			x := refuse(CodeUnavailable, "the audit trail did not take the record; nothing was changed")
			x.RetryAfter = 5
			s.Log.Error("groups: the intent records were not handed over; change not made", "action", action)
			x.write(w)
			return
		}
		// The change is made on a context of its own: a browser that goes away must not cut a call off half way and
		// leave it recorded as failed when the provider may have done it. Losing the turn does end it: another change of the
		// group may begin.
		run := c.held
		if run == nil {
			run = context.WithoutCancel(ctx)
		}
		status, body, err := s.exec(run, p)
		entry.Phase, entry.Success = PhaseDone, err == nil
		if err != nil {
			x := s.execRefusal(err, p.group)
			entry.Status = x.HTTP()
			entry.Unknown = x.unknown
			s.recordDone(ctx, entry)
			x.write(w)
			return
		}
		entry.Status = status
		s.recordDone(ctx, entry)
		if body == nil {
			w.WriteHeader(status)
			return
		}
		writeJSON(w, status, body)
	}
}

// exec makes the change, unless its turn was lost since the reads.
func (s *Service) exec(run context.Context, p *plan) (int, any, error) {
	if run.Err() != nil {
		ref := refuse(CodeUnavailable, "the change lost its turn before it was made; nothing was changed")
		ref.RetryAfter = 5
		return 0, nil, ref
	}
	ctx, cancel := context.WithTimeout(run, execTimeout)
	defer cancel()
	return p.exec(ctx)
}

func (s *Service) recordDone(ctx context.Context, e Entry) {
	if err := s.Recorder.Record(context.WithoutCancel(ctx), e); err != nil {
		s.Log.Error("groups: the result record could not be handed over", "action", e.Action)
	}
}

// execTimeout bounds one change at the provider.
const execTimeout = 60 * time.Second

// answerTime is for writing the answer.
const answerTime = 3 * time.Second

// changeTimeout is what a change may take in all, from its checks to its answer: its turn, what it reads, its intents, the
// change itself, giving the turn back, and the answer.
const changeTimeout = turnWait + readTimeout + intentsWait + execTimeout + renewDeadline + answerTime

func (s *Service) execRefusal(err error, group string) *Refusal {
	var ref *Refusal
	switch {
	case errors.As(err, &ref):
		return ref
	case errors.Is(err, ErrNotFound):
		ref = refuse(CodeNotFound, "the group is gone")
	case errors.Is(err, ErrPersonNotFound):
		ref = refuse(CodePersonNotFound, "no such person")
	case errors.Is(err, ErrAlreadyExists):
		ref = refuse(CodeAlreadyExists, "a group with that name already exists")
	case !errors.Is(err, ErrOutcomeUnknown):
		// Nothing was sent, or the provider clearly refused: nothing was changed. The log line carries the status
		// (a 403 means this service's own client lacks a role).
		s.Log.Warn("groups: the change was not made", "error", err.Error())
		ref = refuse(CodeUnavailable, "the identity provider could not make the change: nothing was changed")
		ref.RetryAfter = 5
	default:
		// The change was sent and no clear answer came: it may have been made. "Nothing was changed" is not true.
		s.Log.Warn("groups: a change was sent and its outcome is unknown", "error", err.Error())
		// No Retry-After: "try again in 5 seconds" is wrong advice when nobody knows whether it was made.
		ref = refuse(CodeOutcomeUnknown, "the identity provider did not answer clearly: the change may or may not have been made; read the group again before trying")
		ref.Causes = []Cause{{Reason: "OutcomeUnknown", Message: "the outcome of the change is unknown"}}
		ref.unknown = true
	}
	ref.Name = group
	return ref
}

func rightsOf(action string) []Right {
	switch action {
	case ActionCreate:
		return []Right{RightCreateGroup}
	case ActionDescribe:
		return []Right{RightUpdateGroup}
	case ActionDelete:
		return []Right{RightDeleteGroup}
	case ActionJoin:
		return []Right{RightAddPerson}
	case ActionLeave:
		return []Right{RightRemovePerson}
	}
	return ChangeRights
}

func encodeCursor(name string) string {
	if name == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(name))
}

func decodeCursor(c string) (string, bool) {
	if c == "" {
		return "", true
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return "", false
	}
	if _, ok := Segments(string(b)); !ok {
		return "", false
	}
	return string(b), true
}

func intParam(r *http.Request, name string, def, lo, hi int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

// decodeBody reads a JSON body of at most MaxBody bytes with no field the contract does not know.
func decodeBody(c *call, v any) *Refusal {
	dec := json.NewDecoder(c.r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			return refuse(CodeBadRequest, "the request is larger than %d bytes", MaxBody)
		}
		return refuse(CodeBadRequest, "the request body is not what this call takes")
	}
	if dec.More() {
		return refuse(CodeBadRequest, "the request body is not what this call takes")
	}
	return nil
}

func isErr(err, target error) bool { return errors.Is(err, target) }

// traced: the request's context with the caller's trace context (traceparent, tracestate) taken over, so that the
// audit records join the trace of the click. Inbound baggage is ignored on purpose.
func traced(r *http.Request) context.Context {
	return propagation.TraceContext{}.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
}

// countRefused counts the 429s of the whole service: the first of a window starts it, and when it ends ONE line says
// how many requests were refused and how many different people asked them. No name: identities belong in audit records.
func (s *Service) countRefused(user string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.refusedWho == nil {
		s.refusedWho = map[string]struct{}{}
		win := s.Settings.RateLogWindow
		if win <= 0 {
			win = time.Minute
		}
		time.AfterFunc(win, func() {
			s.rateMu.Lock()
			n, who := s.refusedN, len(s.refusedWho)
			s.refusedN, s.refusedWho = 0, nil
			s.rateMu.Unlock()
			s.Log.Warn("groups: requests refused for too many requests", "refused", n, "people", who, "window", win.String())
		})
	}
	s.refusedN++
	s.refusedWho[user] = struct{}{}
}
