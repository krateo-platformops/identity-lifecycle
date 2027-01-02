package people

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider/keycloak"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider/providertest"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// inTime is the budget and a second for everything else.
const inTime = readingWaits + time.Second

// A stage is the accounts of a Fake behind Keycloak's admin API, as far as the client asks for it. How it behaves can be
// changed while it runs.
type stage struct {
	p   *providertest.Fake
	srv *httptest.Server

	mu   sync.Mutex
	asks []string // every request so far, the newest last
	// before runs ahead of every answer with the number of the request; true: it has dealt with the request.
	before func(n int, w http.ResponseWriter, r *http.Request) bool
}

func (g *stage) behave(f func(n int, w http.ResponseWriter, r *http.Request) bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.before, g.asks = f, nil
}

// asked is how many requests since the last behave had this in their path.
func (g *stage) asked(part string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, a := range g.asks {
		if strings.Contains(a, part) {
			n++
		}
	}
	return n
}

func hangs(_ int, _ http.ResponseWriter, r *http.Request) bool {
	<-r.Context().Done()
	return true
}

func hangsButForTheToken(n int, w http.ResponseWriter, r *http.Request) bool {
	return !strings.HasSuffix(r.URL.Path, "/token") && hangs(n, w, r)
}

func hangsAfter(answers int) func(int, http.ResponseWriter, *http.Request) bool {
	return func(n int, w http.ResponseWriter, r *http.Request) bool { return n > answers && hangs(n, w, r) }
}

func takes(d time.Duration) func(int, http.ResponseWriter, *http.Request) bool {
	return func(_ int, _ http.ResponseWriter, r *http.Request) bool {
		select {
		case <-time.After(d):
			return false
		case <-r.Context().Done():
			return true
		}
	}
}

func answers(status int, part string) func(int, http.ResponseWriter, *http.Request) bool {
	return func(_ int, w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, part) {
			return false
		}
		w.WriteHeader(status)
		return true
	}
}

func (g *stage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body) // so that a caller who goes away is noticed
	g.mu.Lock()
	g.asks = append(g.asks, r.URL.Path)
	n, before := len(g.asks), g.before
	g.mu.Unlock()
	if before != nil && before(n, w, r) {
		return
	}
	send := func(v any, err error) {
		switch {
		case errors.Is(err, provider.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
		case err != nil:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	type object map[string]any
	user := func(a provider.Account) object {
		return object{"id": a.ID, "username": a.Username, "enabled": a.Enabled}
	}
	users := func(as []provider.Account, err error) {
		out := []object{}
		for _, a := range as {
			out = append(out, user(a))
		}
		send(out, err)
	}
	ctx, q := r.Context(), r.URL.Query()
	first, _ := strconv.Atoi(q.Get("first"))
	size, _ := strconv.Atoi(q.Get("max"))
	path, admin := strings.CutPrefix(r.URL.Path, "/admin/realms/people/")
	part := strings.Split(path, "/")
	switch {
	case strings.HasSuffix(r.URL.Path, "/token"):
		claims, _ := json.Marshal(object{"iss": g.p.IssuerURL})
		send(object{"access_token": "h." + base64.RawURLEncoding.EncodeToString(claims) + ".s", "expires_in": 300}, nil)
	case strings.HasSuffix(r.URL.Path, "/openid-configuration"):
		send(object{"issuer": g.p.IssuerURL}, nil)
	case !admin:
		w.WriteHeader(http.StatusNotFound)
	case path == "clients":
		out := []object{{"id": "plain", "serviceAccountsEnabled": false}}
		for id := range g.p.ServiceAccounts {
			out = append(out, object{"id": id, "serviceAccountsEnabled": true})
		}
		send(out, nil)
	case part[0] == "clients":
		send(object{"id": part[1]}, nil)
	case path == "users" && q.Has("username"):
		a, err := g.p.ByUsername(ctx, q.Get("username"))
		if err != nil {
			users(nil, nil)
			return
		}
		users([]provider.Account{a}, nil)
	case path == "users":
		users(g.p.Search(ctx, q.Get("search"), first, size))
	case part[0] == "users" && len(part) == 2:
		a, err := g.p.Account(ctx, part[1])
		send(user(a), err)
	case part[0] == "users" && part[2] == "credentials":
		out := []object{}
		if g.p.SignIns[part[1]].Password {
			out = append(out, object{"type": "password"})
		}
		send(out, nil)
	case part[0] == "users":
		send([]object{}, nil)
	case part[0] == "group-by-path":
		gr, err := g.p.Group(ctx, strings.TrimPrefix(path, "group-by-path"))
		send(object{"id": gr.ID, "path": gr.Path}, err)
	case part[2] == "children":
		gs, err := g.p.Subgroups(ctx, part[1])
		out := []object{}
		for _, gr := range gs[min(first, len(gs)):] {
			out = append(out, object{"id": gr.ID, "path": gr.Path})
		}
		send(out, err)
	default:
		as, err := g.p.Members(ctx, part[1], MemberCap)
		users(as[min(first, len(as)):], err)
	}
}

// staged is the app on a real client of a stage, with this many people whose access was ended.
func staged(t *testing.T, ended int) (*app, *stage) {
	t.Helper()
	a := newApp(t)
	for i := range ended {
		id, name := fmt.Sprintf("p%02d", i), fmt.Sprintf("person%02d", i)
		a.p.Accounts = append(a.p.Accounts, provider.Account{ID: id, Username: name})
		o := object(name, name, userlifecyclev1alpha1.StateDeactivated)
		o.UID, o.Status.AccountID = types.UID("uid-"+id), id
		if err := a.client.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	g := &stage{p: a.p}
	g.srv = httptest.NewServer(g)
	t.Cleanup(g.srv.Close)
	a.onClient(t, g.srv.URL)
	a.s.Names = &fakeNames{holders: map[string]string{"joexample": "j1"}}
	// The rights are asked of the cluster: never with the time that is left for the provider.
	allowed := a.s.Allowed
	a.s.Allowed = func(ctx context.Context, id serve.Identity, what authorizationv1.ResourceAttributes) (bool, error) {
		if _, has := ctx.Deadline(); has && ctx.Value(budgetKey{}) != nil {
			t.Error("the rights of a reading were asked with the provider's deadline")
		}
		if ctx.Err() != nil {
			t.Error("the rights were asked with a context that is over")
		}
		return allowed(ctx, id, what)
	}
	return a, g
}

func (a *app) onClient(t *testing.T, url string) {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := keycloak.New(keycloak.Config{URL: url, Realm: "people", ClientID: "people", SecretFile: secret})
	if err != nil {
		t.Fatal(err)
	}
	a.g.Provider = c
}

func (a *app) timed(t *testing.T, path string) (int, map[string]any) {
	t.Helper()
	began := time.Now()
	status, body := a.call("ada", http.MethodGet, path, "")
	took := time.Since(began)
	t.Logf("GET %q: %d after %.2f s", path, status, took.Seconds())
	if took > inTime {
		t.Errorf("GET %q answered after %.1f s, want at most %s", path, took.Seconds(), inTime)
	}
	return status, body
}

func states(body map[string]any) map[string]int {
	out := map[string]int{}
	for _, r := range rows(body) {
		out[r["state"].(string)]++
	}
	return out
}

func blockedCode(body map[string]any) string {
	b, _ := body["blocked"].(map[string]any)
	c, _ := b["code"].(string)
	return c
}

// wantSilent: the answer without the accounts, as it is whatever the reason.
func wantSilent(t *testing.T, status int, body map[string]any, ended int) {
	t.Helper()
	missing, _ := json.Marshal(body["missing"])
	can, _ := json.Marshal(body["can"])
	if status != 200 || body["complete"] != false || states(body)["unknown"] != ended || len(rows(body)) != ended ||
		string(missing) != `[{"code":"provider_unavailable","message":"accounts cannot be read right now","what":"accounts"}]` ||
		blockedCode(body) != CodeProviderDown || string(can) != `{"deactivate":false,"reactivate":false}` {
		t.Errorf("without the accounts: %d complete=%v %v missing=%s blocked=%v can=%s", status, body["complete"], states(body), missing, body["blocked"], can)
	}
}

func wantWhole(t *testing.T, status int, body map[string]any) {
	t.Helper()
	can, _ := json.Marshal(body["can"])
	if status != 200 || body["complete"] != true || body["blocked"] != nil || states(body)["unknown"] != 0 || rows(body)["sam.example"]["kind"] != KindProtected ||
		string(can) != `{"deactivate":true,"reactivate":true}` {
		t.Errorf("not the whole answer: %d complete=%v %v blocked=%v can=%s", status, body["complete"], states(body), body["blocked"], can)
	}
}

const most = "?limit=100"

// Nothing comes from the provider: every reading answers in time with what the records say, and after the first silence
// nothing more is asked.
func TestAReadingWithASilentProvider(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		behave func(int, http.ResponseWriter, *http.Request) bool
		asked  int // requests of one reading; -1: none can be counted
	}{
		"hangs":                  {hangs, 1},
		"hangs after the token":  {hangsButForTheToken, 2},
		"answers 503":            {answers(503, "/"), 1},
		"refuses the connection": {nil, -1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, g := staged(t, 50)
			if c.asked < 0 {
				g.srv.Close()
			}
			for _, q := range []string{most, most + "&state=deactivated"} {
				g.behave(c.behave)
				status, body := a.timed(t, q)
				wantSilent(t, status, body, 50)
				if n := g.asked("/"); c.asked > 0 && n > c.asked {
					t.Errorf("GET %q asked the silent provider %d times, want %d", q, n, c.asked)
				}
			}
			// One person whom a record names, and one whom none does.
			status, body := a.timed(t, "/p07")
			if status != 200 || body["account"] != "unknown" || body["state"] != "unknown" || body["username"] != "person07" || body["signIn"] != signInUnknown ||
				body["platformUsernameHolder"] != nameUnknown || body["lifecycle"] == nil || actions(body)["reactivate"] != CodeProviderDown {
				t.Errorf("a person of a record: %d %v", status, body)
			}
			if status, body = a.timed(t, "/j1"); status != 503 || reason(body) != CodeProviderDown {
				t.Errorf("a person without a record: %d %v", status, body)
			}
		})
	}
}

// Each answer takes two seconds. What came in time is used: who is there first, then what can be changed.
func TestAReadingWithASlowProvider(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	g.behave(takes(2 * time.Second))
	status, body := a.timed(t, most)
	if status != 200 || body["complete"] != true || states(body)["unknown"] != 0 || rows(body)["jo.example"]["state"] != "active" || blockedCode(body) != CodeProviderDown {
		t.Errorf("the list: %d complete=%v %v blocked=%v", status, body["complete"], states(body), body["blocked"])
	}
	// The token is there by now: two people are read, the third is cut off, and nobody is called gone.
	status, body = a.timed(t, most+"&state=deactivated")
	if got := states(body); status != 200 || body["complete"] != false || got["unknown"] != 48 || len(rows(body)) != 50 {
		t.Errorf("the ended: %d complete=%v %v", status, body["complete"], got)
	}
	if status, body = a.timed(t, "/j1"); status != 200 || body["account"] != "enabled" || actions(body)["deactivate"] != CodeProviderDown || body["signIn"] != signInUnknown {
		t.Errorf("one person: %d %v", status, body)
	}
}

// It stops in the middle of a reading: who was read is shown as read, the others as unknown.
func TestAReadingThatIsCutOffHalfWay(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	g.behave(hangsAfter(11)) // the token and ten people
	status, body := a.timed(t, most+"&state=deactivated")
	if got := states(body); status != 200 || body["complete"] != false || got["unknown"] != 40 || len(rows(body)) != 50 {
		t.Errorf("half way: %d complete=%v %v", status, body["complete"], got)
	}
	if n := g.asked("/"); n != 12 {
		t.Errorf("%d requests, want 12: the one without an answer is the last", n)
	}
}

// An answer about one thing is no silence: the reading goes on to the next.
func TestAnAnswerAboutOneThingIsNoSilence(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	a.p.Accounts = a.p.Accounts[:len(a.p.Accounts)-1] // person49's account is deleted
	status, body := a.timed(t, most+"&state=deactivated")
	if got := states(body); status != 200 || body["complete"] != true || got["unknown"] != 0 || len(rows(body)) != 50 || body["blocked"] != nil {
		t.Errorf("one account is gone: %d complete=%v %v blocked=%v", status, body["complete"], got, body["blocked"])
	}
	for what, c := range map[string]struct {
		behave func(int, http.ResponseWriter, *http.Request) bool
		signIn string
	}{
		"404": {answers(404, "/users/j1/credentials"), signInUnknown},
		"403": {answers(403, "/users/j1/credentials"), signInUnknown},
	} {
		g.behave(c.behave)
		a.s.forgetHolder("j1")
		if status, body = a.timed(t, "/j1"); status != 200 || body["signIn"] != c.signIn || body["platformUsernameHolder"] != nameOfPerson {
			t.Errorf("%s for the credentials ends the reading: %d signIn=%v platformUsernameHolder=%v", what, status, body["signIn"], body["platformUsernameHolder"])
		}
	}
	// The clients are refused to the service: everybody is listed, nothing can be changed.
	a, g = staged(t, 0)
	g.behave(answers(403, "/clients"))
	status, body = a.timed(t, most)
	if status != 200 || body["complete"] != true || blockedCode(body) != CodeProviderDown || rows(body)["jo.example"] == nil || g.asked("/group-by-path/admins") == 0 {
		t.Errorf("the clients are refused: %d complete=%v blocked=%v", status, body["complete"], body["blocked"])
	}
}

// Keycloak cannot load one of fifty people: that row is unknown, and everything else is as if nothing had happened.
func TestA500AboutOnePersonIsNoSilence(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	path := most + "&state=deactivated"
	status, body := a.timed(t, path)
	can, _ := json.Marshal(body["can"])
	if status != 200 || body["complete"] != true || states(body)["unknown"] != 0 || string(can) != `{"deactivate":true,"reactivate":true}` {
		t.Fatalf("INVALID: the healthy reading: %d complete=%v %v can=%s", status, body["complete"], states(body), can)
	}
	g.behave(func(_ int, w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("username") != "person02" {
			return false
		}
		w.WriteHeader(http.StatusInternalServerError)
		return true
	})
	status, body = a.timed(t, path)
	now, _ := json.Marshal(body["can"])
	if status != 200 || body["complete"] != false || len(rows(body)) != 50 || states(body)["unknown"] != 1 || rows(body)["person02"]["state"] != "unknown" ||
		body["blocked"] != nil || string(now) != string(can) {
		t.Errorf("a 500 about one person: %d complete=%v %v blocked=%v can=%s", status, body["complete"], states(body), body["blocked"], now)
	}
}

// These four say that nobody is answered right now: the first one ends the reading.
func TestTheProviderIsUnavailable(t *testing.T) {
	t.Parallel()
	for _, code := range []int{429, 502, 503, 504} {
		a, g := staged(t, 50)
		status, body := a.timed(t, most) // the token is there
		wantWhole(t, status, body)
		g.behave(answers(code, "/"))
		status, body = a.timed(t, most+"&state=deactivated")
		wantSilent(t, status, body, 50)
		if n := g.asked("/"); n != 1 {
			t.Errorf("after a %d the provider was asked %d times, want 1", code, n)
		}
	}
}

// Without a token nothing can be asked, whatever the answer to the request for it was: one attempt, nobody is called
// gone, and a change is refused for the same reason.
func TestNoTokenIsSilence(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"400": {400, ""}, "404": {404, ""}, "500": {500, ""}, "503": {503, ""},
		"200 without a token": {200, `{"expires_in":300}`},
		"200 unreadable":      {200, "<html>"},
	} {
		a, g := staged(t, 50)
		g.behave(func(_ int, w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/token") {
				return false
			}
			w.Header().Set("Retry-After", "9")
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
			return true
		})
		status, body := a.timed(t, most+"&state=deactivated")
		if code := blockedCode(body); code != CodeProviderDown {
			t.Errorf("token %s: blocked %q, want %q", name, code, CodeProviderDown)
		}
		wantSilent(t, status, body, 50)
		if n := g.asked("/"); n != 1 {
			t.Errorf("token %s: %d requests, want 1", name, n)
		}
		if status, body = a.timed(t, "/p07"); status != 200 || body["account"] != "unknown" {
			t.Errorf("token %s says something about a person: %d account=%v", name, status, body["account"])
		}
		if status, body = a.call("ada", http.MethodPost, "/j1/deactivate", joBody); status != 503 || reason(body) != CodeProviderDown || len(a.objects(t)) != 50 {
			t.Errorf("token %s, a change: %d %v", name, status, body)
		}
		_, err := a.g.Provider.Account(t.Context(), "j1")
		var u *provider.Unanswered
		if !errors.As(err, &u) || u.OneThing || (c.status == 503 && u.RetryAfter != 9*time.Second) {
			t.Errorf("token %s: the error of a read is %#v", name, err)
		}
	}
}

// One 500 after the other, each after two seconds: the reading goes on, and no longer than its time.
func TestSlow500sEndInTime(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	status, body := a.timed(t, most) // the token is there
	wantWhole(t, status, body)
	wait := takes(2 * time.Second)
	g.behave(func(n int, w http.ResponseWriter, r *http.Request) bool {
		if !wait(n, w, r) {
			w.WriteHeader(http.StatusInternalServerError)
		}
		return true
	})
	status, body = a.timed(t, most+"&state=deactivated")
	wantSilent(t, status, body, 50)
	if n := g.asked("/"); n != 3 {
		t.Errorf("slow 500s: %d requests, want 3 in five seconds", n)
	}
}

// Ten at once: all in time while the provider hangs, and all whole right after it is back. Then one of them resolves the
// protected accounts and gets the token for all.
func TestTenReadingsAtOnce(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	ten := func(check func(int, map[string]any)) {
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() { check(a.timed(t, most)) })
		}
		wg.Wait()
	}
	g.behave(hangs)
	ten(func(status int, body map[string]any) { wantSilent(t, status, body, 50) })
	g.behave(takes(20 * time.Millisecond))
	ten(func(status int, body map[string]any) { wantWhole(t, status, body) })
	if tokens, clients := g.asked("/token"), g.asked("/people/clients"); tokens != 1 || clients != 2 {
		t.Errorf("ten readings asked for %d tokens and %d times for the clients, want 1 and 2 (the list and one service account)", tokens, clients)
	}
}

// A change waits longer than a reading. A reading does not wait for it, and the change keeps its own time.
func TestAReadingBesideAChange(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	g.behave(hangs)
	done := make(chan struct{})
	go func() {
		defer close(done)
		began := time.Now()
		status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
		if took := time.Since(began); status != 503 || reason(body) != CodeProviderDown || took < 9*time.Second {
			t.Errorf("the change: %d %v after %s, want its own ten seconds", status, body, took)
		}
	}()
	for g.asked("/token") == 0 { // the change holds the turn to ask for the token
		time.Sleep(10 * time.Millisecond)
	}
	status, body := a.timed(t, most)
	wantSilent(t, status, body, 50)
	<-done
}

// Somebody else is resolving the protected accounts and does not come to an end.
func TestAReadingDoesNotWaitForEverForTheProtectedAccounts(t *testing.T) {
	t.Parallel()
	a, _ := staged(t, 0)
	a.s.resolving <- struct{}{}
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		status, body := a.timed(t, most)
		if status != 200 || body["complete"] != true || blockedCode(body) != CodeProviderDown || rows(body)["jo.example"] == nil {
			t.Errorf("%d %v", status, body)
		}
	}()
	select {
	case <-answered:
	case <-time.After(2 * inTime):
		t.Fatal("the reading still waits for the protected accounts")
	}
	<-a.s.resolving
	status, body := a.timed(t, most)
	wantWhole(t, status, body)
}

// A caller who goes away ends the reading, and leaves nothing behind that the next one waits for.
func TestACallerWhoGoesAway(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 50)
	a.s.Allowed = func(context.Context, serve.Identity, authorizationv1.ResourceAttributes) (bool, error) {
		return true, nil
	}
	g.behave(hangs)
	ctx, leave := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer leave()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/identity/v1/people"+most, nil)
	r.Header.Set("Authorization", "Bearer ada")
	began := time.Now()
	a.h.ServeHTTP(httptest.NewRecorder(), r)
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the reading went on for %s after the caller had gone", took)
	}
	g.behave(nil)
	status, body := a.timed(t, most)
	wantWhole(t, status, body)
}

// A change, and the person it is answered with, take the time they need: more in all than a reading has.
func TestAChangeHasNoReadingsBudget(t *testing.T) {
	t.Parallel()
	a, g := staged(t, 0)
	g.behave(takes(400 * time.Millisecond))
	began := time.Now()
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	took := time.Since(began)
	t.Logf("the change: %d after %.2f s, %d requests", status, took.Seconds(), g.asked("/"))
	if took < 2*readingWaits {
		t.Errorf("INVALID: the change took only %s", took)
	}
	if status != 202 || len(a.objects(t)) != 1 || body["account"] != "enabled" || actions(body)["reactivate"] != "" {
		t.Errorf("a change that takes long is cut short: %d %v", status, body)
	}
}
