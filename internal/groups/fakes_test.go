package groups

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
)

// ---- a provider in memory ----

type fakeProvider struct {
	mu       sync.Mutex
	caps     Capabilities
	groups   map[string]*Group // by id
	members  map[string]map[string]bool
	people   map[string]Person // by id
	rules    []Rule
	linked   map[string]map[string]bool
	linkedIn bool // Linked reports complete=false
	next     int
	fail     map[string]error // method name -> error
	calls    map[string]int
}

func newFake() *fakeProvider {
	return &fakeProvider{
		caps:   Capabilities{Nested: true, Descriptions: true, Rules: true},
		groups: map[string]*Group{}, members: map[string]map[string]bool{}, people: map[string]Person{},
		linked: map[string]map[string]bool{}, fail: map[string]error{}, calls: map[string]int{},
	}
}

func (f *fakeProvider) err(m string) error {
	f.calls[m]++
	return f.fail[m]
}

// add makes a group by full name, with its parents.
func (f *fakeProvider) add(name string, desc ...string) *Group {
	segs, _ := Segments(name)
	parent := ""
	cur := ""
	var g *Group
	for _, s := range segs {
		cur = cur + "/" + s
		found := false
		for _, x := range f.groups {
			if x.Name == cur {
				g, found = x, true
			}
		}
		if !found {
			f.next++
			g = &Group{ID: fmt.Sprintf("g%d", f.next), Name: cur, ParentID: parent}
			f.groups[g.ID] = g
		}
		parent = g.ID
	}
	if len(desc) > 0 {
		g.Description = desc[0]
	}
	return g
}

func (f *fakeProvider) person(username string) Person {
	f.next++
	p := Person{ID: fmt.Sprintf("u%d", f.next), Username: username, DisplayName: strings.ToUpper(username[:1]) + username[1:]}
	f.people[p.ID] = p
	return p
}

func (f *fakeProvider) join(g *Group, p Person) {
	if f.members[g.ID] == nil {
		f.members[g.ID] = map[string]bool{}
	}
	f.members[g.ID][p.ID] = true
}

func (f *fakeProvider) byName(n string) *Group {
	for _, g := range f.groups {
		if g.Name == n {
			return g
		}
	}
	return nil
}

func (f *fakeProvider) Capabilities() Capabilities { return f.caps }

func (f *fakeProvider) Groups(_ context.Context, after string, limit int) ([]Group, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("Groups"); err != nil {
		return nil, false, err
	}
	var all []Group
	for _, g := range f.groups {
		if after == "" || Less(after, g.Name) {
			all = append(all, *g)
		}
	}
	sort.Slice(all, func(i, j int) bool { return Less(all[i].Name, all[j].Name) })
	if len(all) > limit {
		return all[:limit], true, nil
	}
	return all, false, nil
}

func (f *fakeProvider) Group(_ context.Context, id string) (Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("Group"); err != nil {
		return Group{}, err
	}
	if g, ok := f.groups[id]; ok {
		return *g, nil
	}
	return Group{}, ErrNotFound
}

func (f *fakeProvider) Children(_ context.Context, id string) ([]Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("Children"); err != nil {
		return nil, err
	}
	var out []Group
	for _, g := range f.groups {
		if g.ParentID == id {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *fakeProvider) CountPeople(_ context.Context, id string, limit int) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("CountPeople"); err != nil {
		return 0, false, err
	}
	n := len(f.members[id])
	if n > limit {
		return limit, true, nil
	}
	return n, false, nil
}

func (f *fakeProvider) People(_ context.Context, id, after string, limit int) ([]Person, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("People"); err != nil {
		return nil, "", err
	}
	var ids []string
	for pid := range f.members[id] {
		ids = append(ids, pid)
	}
	sort.Strings(ids)
	start := 0
	if after != "" {
		fmt.Sscanf(after, "o%d", &start)
	}
	var out []Person
	for i := start; i < len(ids) && len(out) < limit; i++ {
		out = append(out, f.people[ids[i]])
	}
	next := ""
	if start+limit < len(ids) {
		next = fmt.Sprintf("o%d", start+limit)
	}
	return out, next, nil
}

func (f *fakeProvider) MemberOf(_ context.Context, personID, groupID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("MemberOf"); err != nil {
		return false, err
	}
	return f.members[groupID][personID], nil
}

func (f *fakeProvider) FindPerson(_ context.Context, username string) (Person, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("FindPerson"); err != nil {
		return Person{}, err
	}
	for _, p := range f.people {
		if p.Username == username {
			return p, nil
		}
	}
	return Person{}, ErrPersonNotFound
}

func (f *fakeProvider) PersonByID(_ context.Context, id string) (Person, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("PersonByID"); err != nil {
		return Person{}, err
	}
	if p, ok := f.people[id]; ok {
		return p, nil
	}
	return Person{}, ErrPersonNotFound
}

func (f *fakeProvider) Rules(context.Context) ([]Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("Rules"); err != nil {
		return nil, err
	}
	return f.rules, nil
}

func (f *fakeProvider) Linked(_ context.Context, provider string, limit int) (map[string]bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("Linked"); err != nil {
		return nil, false, err
	}
	return f.linked[provider], !f.linkedIn, nil
}

func (f *fakeProvider) CreateGroup(_ context.Context, parentID, _, name, desc string) (Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("CreateGroup"); err != nil {
		return Group{}, err
	}
	full := "/" + name
	if parentID != "" {
		p, ok := f.groups[parentID]
		if !ok {
			return Group{}, ErrNotFound
		}
		full = p.Name + "/" + name
	}
	for _, g := range f.groups {
		if g.Name == full {
			return Group{}, ErrAlreadyExists
		}
	}
	f.next++
	g := &Group{ID: fmt.Sprintf("g%d", f.next), Name: full, ParentID: parentID, Description: desc}
	f.groups[g.ID] = g
	return *g, nil
}

func (f *fakeProvider) SetDescription(_ context.Context, id, d string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("SetDescription"); err != nil {
		return err
	}
	g, ok := f.groups[id]
	if !ok {
		return ErrNotFound
	}
	g.Description = d
	return nil
}

func (f *fakeProvider) DeleteGroup(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("DeleteGroup"); err != nil {
		return err
	}
	if _, ok := f.groups[id]; !ok {
		return ErrNotFound
	}
	delete(f.groups, id)
	delete(f.members, id)
	return nil
}

func (f *fakeProvider) AddPerson(_ context.Context, gid, pid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("AddPerson"); err != nil {
		return err
	}
	if f.members[gid] == nil {
		f.members[gid] = map[string]bool{}
	}
	f.members[gid][pid] = true
	return nil
}

func (f *fakeProvider) RemovePerson(_ context.Context, gid, pid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err("RemovePerson"); err != nil {
		return err
	}
	delete(f.members[gid], pid)
	return nil
}

// ---- cluster, rights, audit ----

type fakeCluster struct {
	bindings    map[string][]Binding
	declared    *Declared
	memberships []MembershipObject
	ended       []MembershipObject
	endCalls    int
	endFailAt   int // with fail["End"]: only this call (1-based) fails; 0: all
	fail        map[string]error
}

func newCluster() *fakeCluster {
	return &fakeCluster{bindings: map[string][]Binding{}, declared: NewDeclared(), fail: map[string]error{}}
}

func (c *fakeCluster) Bindings(context.Context) (map[string][]Binding, error) {
	return c.bindings, c.fail["Bindings"]
}
func (c *fakeCluster) Declared(context.Context) (*Declared, error) {
	return c.declared, c.fail["Declared"]
}
func (c *fakeCluster) Memberships(context.Context, string, string) ([]MembershipObject, error) {
	return c.memberships, c.fail["Memberships"]
}
func (c *fakeCluster) End(_ context.Context, m MembershipObject) error {
	c.endCalls++
	if err := c.fail["End"]; err != nil && (c.endFailAt == 0 || c.endCalls == c.endFailAt) {
		return err
	}
	c.ended = append(c.ended, m)
	var left []MembershipObject
	for _, x := range c.memberships {
		if x != m {
			left = append(left, x)
		}
	}
	c.memberships = left
	return nil
}

type fakeAuth struct {
	mu   sync.Mutex
	deny map[Right]bool
	all  bool // deny everything
	err  error
	asks []Identity
}

func (a *fakeAuth) Allowed(_ context.Context, id Identity, r Right) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asks = append(a.asks, id)
	if a.err != nil {
		return false, a.err
	}
	return !a.all && !a.deny[r], nil
}

type fakeRecorder struct {
	mu          sync.Mutex
	entries     []Entry
	failAllowed bool
	// failIntent: the intent at this 1-based position of a change's batch is not accepted (the ones before it were).
	failIntent int
}

func (r *fakeRecorder) RecordIntents(_ context.Context, es []Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range es {
		if r.failAllowed || (r.failIntent > 0 && i+1 == r.failIntent) {
			return errors.New("sink down")
		}
		r.entries = append(r.entries, e)
	}
	return nil
}

func (r *fakeRecorder) Record(_ context.Context, e Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Phase == PhaseAllowed && (r.failAllowed || r.failIntent == 1) {
		return errors.New("sink down")
	}
	r.entries = append(r.entries, e)
	return nil
}

func (r *fakeRecorder) phases() []string {
	var out []string
	for _, e := range r.entries {
		out = append(out, e.Phase)
	}
	return out
}

// fakeOrder is an Order in one process. It says which turns were asked for, and when somebody waits.
type fakeOrder struct {
	mu      sync.Mutex
	slots   map[string]chan struct{}
	asked   []string
	given   int // back
	err     error
	waiting chan string        // gets the id when a change finds the turn taken
	lose    context.CancelFunc // ends the turn that is being had
}

func newOrder() *fakeOrder {
	return &fakeOrder{slots: map[string]chan struct{}{}, waiting: make(chan string, 100)}
}

func (o *fakeOrder) Take(ctx context.Context, id string) (context.Context, func(), error) {
	o.mu.Lock()
	o.asked = append(o.asked, id)
	if o.err != nil {
		defer o.mu.Unlock()
		return nil, nil, o.err
	}
	slot := o.slots[id]
	if slot == nil {
		slot = make(chan struct{}, 1)
		o.slots[id] = slot
	}
	o.mu.Unlock()
	select {
	case slot <- struct{}{}:
	default:
		o.waiting <- id
		select {
		case slot <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return nil, nil, errTaken
		}
	}
	held, cancel := context.WithCancel(context.WithoutCancel(ctx))
	o.mu.Lock()
	o.lose = cancel
	o.mu.Unlock()
	return held, func() {
		cancel()
		o.mu.Lock()
		o.given++
		o.mu.Unlock()
		<-slot
	}, nil
}

// allBack: every turn taken was given back.
func (o *fakeOrder) allBack() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.slots {
		if len(s) > 0 {
			return false
		}
	}
	return o.given == len(o.asked)
}

// ---- tokens: a test issuer ----

type issuer struct {
	key *rsa.PrivateKey
}

var (
	keyOnce sync.Once
	keys    [2]*rsa.PrivateKey
	keyN    int
	keyMu   sync.Mutex
)

// newIssuer hands out one of two keys, generated once: the tests need "another key", not many.
func newIssuer(t *testing.T) *issuer {
	keyOnce.Do(func() {
		for i := range keys {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			keys[i] = k
		}
	})
	keyMu.Lock()
	defer keyMu.Unlock()
	keyN++
	return &issuer{key: keys[keyN%2]}
}

func (i *issuer) token(t *testing.T, o jwtutil.CreateTokenOptions) string {
	t.Helper()
	o.PrivateKey, o.KeyID = i.key, "k1"
	if o.Duration == 0 {
		o.Duration = time.Hour
	}
	if o.Principal == "" {
		o.Principal = jwtutil.PrincipalHuman
	}
	s, err := jwtutil.CreateToken(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (i *issuer) checker() JWKSChecker {
	return JWKSChecker{Keys: jwtutil.NewStaticKeySource(&i.key.PublicKey), Audience: "krateo-groups", Issuer: "krateo.io"}
}

// ---- the service under test ----

type rig struct {
	t    *testing.T
	svc  *Service
	prov *fakeProvider
	kube *fakeCluster
	auth *fakeAuth
	rec  *fakeRecorder
	ord  *fakeOrder
	iss  *issuer
	now  time.Time
}

const testOrigin = "https://portal.example.com"

func newRig(t *testing.T) *rig {
	r := &rig{t: t, prov: newFake(), kube: newCluster(), auth: &fakeAuth{deny: map[Right]bool{}}, rec: &fakeRecorder{}, ord: newOrder(), iss: newIssuer(t), now: time.Now()}
	prot, err := NewProtected([]string{"/admins", "/devs"})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = &Service{
		Settings: Settings{Prefix: "/identity/v1/groups", Origin: testOrigin, ACR: "gold", EffectiveWithinSeconds: 3600},
		Provider: r.prov, Tokens: r.iss.checker(), Auth: r.auth, Cluster: r.kube, Recorder: r.rec, Order: r.ord, Protected: prot,
		Now: func() time.Time { return r.now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return r
}

// session is a sign-in token: no audience, no second factor.
func (r *rig) session() string {
	return r.iss.token(r.t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins"}})
}

// exchange is a token from authn's /exchange: our audience, the second-factor group, a fresh auth_time.
func (r *rig) exchange() string {
	return r.iss.token(r.t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins", "krateo:loa:2"},
		Audience: []string{"krateo-groups"}, AuthTime: time.Now().Add(-time.Minute), Duration: 5 * time.Minute})
}

type resp struct {
	*httptest.ResponseRecorder
}

// serverWriter is a ResponseRecorder that takes a deadline for the answer, as the writer of net/http's server does.
type serverWriter struct {
	*httptest.ResponseRecorder
}

func (serverWriter) SetWriteDeadline(time.Time) error { return nil }

func (r *rig) do(method, path, body, token, origin string) resp {
	r.t.Helper()
	req := httptest.NewRequest(method, "/identity/v1/groups"+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.svc.Handler().ServeHTTP(w, req)
	return resp{w}
}

func (r *rig) change(method, path, body string) resp {
	return r.do(method, path, body, r.exchange(), testOrigin)
}

func (r *rig) get(path string) resp { return r.do(http.MethodGet, path, "", r.session(), "") }

type rsaPublicKey = rsa.PublicKey

func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
func httpRequest(m, p string) *http.Request        { return httptest.NewRequest(m, p, nil) }
