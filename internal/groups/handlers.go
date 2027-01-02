package groups

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

type groupJSON struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ParentID string `json:"parentId"`
	// Description is "" for a group without one, and left out when the identity provider keeps no descriptions.
	Description      *string  `json:"description,omitempty"`
	People           *int     `json:"people,omitempty"`
	PeopleMore       bool     `json:"peopleMore"`
	Bindings         int      `json:"bindings"`
	Protected        bool     `json:"protected"`
	FromInstallation bool     `json:"fromInstallation"`
	Allows           []string `json:"allows"`
}

type ruleJSON struct {
	Provider   providerJSON    `json:"provider"`
	Conditions []conditionJSON `json:"conditions"`
	Match      string          `json:"match"`
	Decides    bool            `json:"decides"`
}

type providerJSON struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type conditionJSON struct {
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
}

type boundJSON struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type canJSON struct {
	Change bool `json:"change"`
	// Reason is "full_names_needed" when nobody can change groups until the sign-in sends full group names.
	Reason string `json:"reason,omitempty"`
}

// canOf is "can" for a person: all five change rights, and full names in the token where the provider has groups
// inside groups. An error in asking is an error: the page must not say "cannot" for "do not know".
func (s *Service) canOf(ctx context.Context, id Identity) (canJSON, error) {
	if s.Provider.Capabilities().Nested && !fullNames(id.Groups) {
		return canJSON{Change: false, Reason: CodeFullNames}, nil
	}
	ok, err := s.canChange(ctx, id)
	return canJSON{Change: ok}, err
}

type topJSON struct {
	Create bool `json:"create"`
}

// listJSON is the answer of the list of groups.
type listJSON struct {
	Can                    canJSON     `json:"can"`
	EffectiveWithinSeconds int         `json:"effectiveWithinSeconds"`
	Items                  []groupJSON `json:"items"`
	NameRule               string      `json:"nameRule"`
	Nested                 bool        `json:"nested"`
	Next                   string      `json:"next"`
	Top                    topJSON     `json:"top"`
}

// peopleJSON is the answer of the people of a group. Total is left out when the count did not finish.
type peopleJSON struct {
	Items      []personJSON `json:"items"`
	Next       string       `json:"next"`
	PeopleMore bool         `json:"peopleMore"`
	Total      *int         `json:"total,omitempty"`
}

// The bodies of the changes.
type createRequest struct {
	ParentID    string `json:"parentId"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type describeRequest struct {
	Description *string `json:"description"`
}

type addPersonRequest struct {
	Username string `json:"username"`
	// PersonID, when given, is the account the caller means: another one behind the username is refused.
	PersonID string `json:"personId"`
}

type detailJSON struct {
	groupJSON
	DeclaredBy []boundJSON `json:"declaredBy,omitempty"`
	Rules      []ruleJSON  `json:"rules"`
	BoundTo    []boundJSON `json:"boundTo"`
	Can        canJSON     `json:"can"`
}

type personJSON struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"displayName"`
	AtNextSignIn string `json:"atNextSignIn"`
	Removable    bool   `json:"removable"`
	// Disabled is written only when true, and only with Settings.RefuseDisabled.
	Disabled bool `json:"disabled,omitempty"`
	// AlreadyMember is written only by the answer to adding somebody who is in the group: nothing was done.
	AlreadyMember bool `json:"alreadyMember,omitempty"`
}

// What can be done to a group (groupJSON.allows).
const (
	allowRemovePeople = "removePeople"
	allowPeople       = "people"
	allowDescribe     = "describe"
	allowDelete       = "delete"
	allowCreateInside = "createInside"
)

// What a person's membership does at their next sign-in.
const (
	atStays       = "stays"
	atRuleDecides = "ruleDecides"
)

// world is what the service reads from the cluster to describe groups.
type world struct {
	bindings map[string][]Binding
	declared *Declared
}

func (s *Service) readWorld(ctx context.Context) (*world, *Refusal) {
	b, err := s.Cluster.Bindings(ctx)
	if err != nil {
		return nil, s.unavailable(err, "the role bindings")
	}
	d, err := s.Cluster.Declared(ctx)
	if err != nil {
		return nil, s.unavailable(err, "the installation's settings")
	}
	return &world{bindings: b, declared: d}, nil
}

// bindingsOf: the bindings that name the group by its full name, exactly. A binding that names the bare name
// ("projects") is another group's as far as RBAC is concerned: the groups claim of a token carries full paths
// where the installation wants them to count.
func (w *world) bindingsOf(name string) []Binding {
	return append([]Binding(nil), w.bindings[name]...)
}

// allows: what can be done to the group at all. Protected: nothing. A reserved name (authn refuses the sign-in of
// everybody in it): only taking people out, describing and deleting. A declared group: no describe, no delete.
func (s *Service) allows(w *world, g Group) []string {
	if s.Protected.Covers(g.Name) {
		return []string{}
	}
	reserved, declared := Reserved(g.Name), w.declared.HasGroup(g.Name)
	out := []string{}
	if reserved {
		out = append(out, allowRemovePeople)
	} else {
		out = append(out, allowPeople)
	}
	if !declared {
		out = append(out, allowDescribe, allowDelete)
	}
	if !reserved {
		out = append(out, allowCreateInside)
	}
	return out
}

func (s *Service) shape(w *world, g Group) groupJSON {
	var description *string
	if s.Provider.Capabilities().Descriptions {
		description = &g.Description
	}
	return groupJSON{
		ID: g.ID, Name: g.Name, ParentID: g.ParentID, Description: description,
		Bindings: len(w.bindingsOf(g.Name)), Protected: s.Protected.Covers(g.Name),
		FromInstallation: w.declared.HasGroup(g.Name), Allows: s.allows(w, g),
	}
}

// count counts the people of a group up to cap; it returns nil when the count did not finish in time.
func (s *Service) count(ctx context.Context, id string, limit int) (*int, bool) {
	ctx, cancel := context.WithTimeout(ctx, s.Settings.CountTimeout)
	defer cancel()
	n, more, err := s.Provider.CountPeople(ctx, id, limit)
	if err != nil {
		s.Log.Info("groups: a count of people did not finish")
		return nil, false
	}
	return &n, more
}

func (s *Service) list(w http.ResponseWriter, c *call) *Refusal {
	limit, ok := intParam(c.r, "limit", 200, 1, 500)
	if !ok {
		return refuse(CodeBadRequest, "limit is a number from 1 to 500")
	}
	after, ok := decodeCursor(c.r.URL.Query().Get("after"))
	if !ok {
		return refuse(CodeBadRequest, "after is not a cursor this service gave")
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return ref
	}
	gs, more, err := s.Provider.Groups(c.ctx, after, limit)
	if err != nil {
		return s.unavailable(err, "the groups")
	}
	can, err := s.canOf(c.ctx, c.id)
	if err != nil {
		return s.unavailable(err, "your rights")
	}
	items := make([]groupJSON, len(gs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, g := range gs {
		items[i] = s.shape(wd, g)
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			items[i].People, items[i].PeopleMore = s.count(c.ctx, g.ID, ListCountCap)
		}()
	}
	wg.Wait()
	next := ""
	if more && len(gs) > 0 {
		next = encodeCursor(gs[len(gs)-1].Name)
	}
	caps := s.Provider.Capabilities()
	writeJSON(w, http.StatusOK, listJSON{
		Items: items, Next: next, Can: can,
		EffectiveWithinSeconds: s.Settings.EffectiveWithinSeconds,
		Top:                    topJSON{Create: can.Change},
		Nested:                 caps.Nested,
		NameRule:               s.Names.String(),
	})
	return nil
}

func (s *Service) fetch(c *call) (Group, *Refusal) {
	id := c.r.PathValue("id")
	if !ValidID(id) {
		return Group{}, refuse(CodeNotFound, "no such group")
	}
	g, err := s.Provider.Group(c.ctx, id)
	switch {
	case err == nil && g.ID == id:
		return g, nil
	case err == nil:
		return Group{}, s.unavailable(errors.New("the provider answered another group"), "the group")
	case isErr(err, ErrNotFound):
		return Group{}, refuse(CodeNotFound, "no such group")
	}
	return Group{}, s.unavailable(err, "the group")
}

// fetchToChange is fetch for a change: it waits for the turn of this group first.
func (s *Service) fetchToChange(c *call) (Group, *Refusal) {
	if id := c.r.PathValue("id"); ValidID(id) {
		if ref := s.inTurn(c, id); ref != nil {
			return Group{}, ref
		}
	}
	return s.fetch(c)
}

func (s *Service) detail(w http.ResponseWriter, c *call) *Refusal {
	g, ref := s.fetch(c)
	if ref != nil {
		return ref
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return ref
	}
	rules, err := s.Provider.Rules(c.ctx)
	if err != nil {
		return s.unavailable(err, "the sign-in rules")
	}
	can, err := s.canOf(c.ctx, c.id)
	if err != nil {
		return s.unavailable(err, "your rights")
	}
	d := detailJSON{groupJSON: s.shape(wd, g), Rules: []ruleJSON{}, BoundTo: []boundJSON{}, Can: can}
	for _, o := range wd.declared.GroupBy(g.Name) {
		d.DeclaredBy = append(d.DeclaredBy, boundJSON{Kind: o.Kind, Name: o.Name, Namespace: o.Namespace})
	}
	d.People, d.PeopleMore = s.count(c.ctx, g.ID, CountCap)
	for _, r := range rules {
		if r.Group == g.Name {
			d.Rules = append(d.Rules, shapeRule(r))
		}
	}
	for _, b := range wd.bindingsOf(g.Name) {
		d.BoundTo = append(d.BoundTo, boundJSON{Kind: b.Kind, Name: b.Name, Namespace: b.Namespace})
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func shapeRule(r Rule) ruleJSON {
	out := ruleJSON{Provider: providerJSON{Name: r.Provider, DisplayName: r.ProviderName}, Conditions: []conditionJSON{}, Match: r.Match, Decides: r.Decides}
	for _, c := range r.Conditions {
		out.Conditions = append(out.Conditions, conditionJSON{Attribute: c.Attribute, Value: c.Value})
	}
	return out
}

// deciders are the sign-in providers whose rules put people into the group at every sign-in.
func deciders(rules []Rule, group string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rules {
		if r.Group == group && r.Decides && !seen[r.Provider] {
			seen[r.Provider] = true
			out = append(out, r.Provider)
		}
	}
	sort.Strings(out)
	return out
}

// atNextSignIn says, for each of the people, whether a rule decides their membership of the group. When the
// provider cannot say who is linked (an incomplete listing), the answer is ruleDecides: the safe side, a
// removal that may not stick is never promised.
func (s *Service) atNextSignIn(ctx context.Context, group string, ids []string) (map[string]string, error) {
	rules, err := s.Provider.Rules(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		out[id] = atStays
	}
	for _, alias := range deciders(rules, group) {
		linked, complete, err := s.Provider.Linked(ctx, alias, CountCap)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if linked[id] || !complete {
				out[id] = atRuleDecides
			}
		}
	}
	return out, nil
}

func (s *Service) people(w http.ResponseWriter, c *call) *Refusal {
	g, ref := s.fetch(c)
	if ref != nil {
		return ref
	}
	limit, ok := intParam(c.r, "limit", 100, 1, 500)
	if !ok {
		return refuse(CodeBadRequest, "limit is a number from 1 to 500")
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return ref
	}
	ps, next, err := s.Provider.People(c.ctx, g.ID, c.r.URL.Query().Get("after"), limit)
	if err != nil {
		return s.unavailable(err, "the people")
	}
	ids := make([]string, len(ps))
	for i, p := range ps {
		ids[i] = p.ID
	}
	at, err := s.atNextSignIn(c.ctx, g.Name, ids)
	if err != nil {
		return s.unavailable(err, "the sign-in rules")
	}
	items := make([]personJSON, len(ps))
	for i, p := range ps {
		items[i] = personJSON{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName, AtNextSignIn: at[p.ID],
			Removable: !s.Protected.Covers(g.Name) && !wd.declared.HasMembership(g.Name, p.Username),
			Disabled:  s.Settings.RefuseDisabled && p.Disabled}
	}
	total, more := s.count(c.ctx, g.ID, CountCap)
	writeJSON(w, http.StatusOK, peopleJSON{Items: items, Next: next, PeopleMore: more, Total: total})
	return nil
}

// ---- changes ----

// declaredRefusal: 403 from_installation_settings, naming the objects that declare it ("declared by KeycloakGroup
// ns/name"): the owner may be a tenant's chart, not the installation. causes[]: reason = the kind, field = namespace/name.
func declaredRefusal(what string, by []Object, name string) *Refusal {
	names := make([]string, len(by))
	causes := make([]Cause, len(by))
	for i, o := range by {
		names[i] = o.String()
		causes[i] = Cause{Reason: o.Kind, Field: o.Field(), Message: "declares " + what}
	}
	who := "the cluster"
	if len(by) > 0 {
		who = strings.Join(names, " and ")
	}
	x := refuse(CodeFromSettings, "%s is declared by %s: change it there", what, who)
	x.Name, x.Causes = name, causes
	return x
}

// reservedRefusal: 403 reserved_group. authn refuses the whole sign-in of everybody in a group whose name has a
// part starting with krateo: or system:, so only taking people out is possible there.
func reservedRefusal(name, what string) *Refusal {
	x := refuse(CodeReserved, "%s has a reserved name (a part starts with krateo: or system:): authn refuses the sign-in of everybody in it, so %s", name, what)
	x.Name = name
	return x
}

// guard: the checks every change on an existing group shares, in the contract's order, after input:
// protected, from the installation's settings.
func (s *Service) guard(g Group, wd *world, what string, inSettingsRefused bool) *Refusal {
	if s.Protected.Covers(g.Name) {
		x := refuse(CodeProtected, "%s is a protected group and cannot be changed here", g.Name)
		x.Name = g.Name
		return x
	}
	if inSettingsRefused && wd.declared.HasGroup(g.Name) {
		return declaredRefusal(g.Name, wd.declared.GroupBy(g.Name), g.Name)
	}
	return nil
}

func (s *Service) create(c *call) (*plan, *Refusal) {
	var in createRequest
	if ref := decodeBody(c, &in); ref != nil {
		return nil, ref
	}
	caps := s.Provider.Capabilities()
	if in.Description != "" && !caps.Descriptions {
		return nil, refuse(CodeBadRequest, "this identity provider keeps no description for a group")
	}
	if !DescriptionOK(in.Description) {
		return nil, refuse(CodeBadRequest, "a description has at most %d characters", MaxDescription)
	}
	if !s.Names.Valid(in.Name) || Reserved(in.Name) {
		return nil, refuse(CodeInvalidName, "a name is lower-case letters, digits and dashes (%s)", s.Names.String())
	}
	parent := Group{}
	if in.ParentID != "" {
		if !caps.Nested {
			return nil, refuse(CodeBadRequest, "this identity provider has no groups inside groups")
		}
		// A group made inside another is a change of that one: it must not be deleted meanwhile.
		if ref := s.inTurn(c, in.ParentID); ref != nil {
			return nil, ref
		}
		g, err := s.Provider.Group(c.ctx, in.ParentID)
		if err != nil {
			if isErr(err, ErrNotFound) {
				return nil, refuse(CodeNotFound, "no such parent group")
			}
			return nil, s.unavailable(err, "the parent group")
		}
		parent = g
	}
	full := Join(parent.Name, in.Name)
	if Depth(full) > MaxDepth {
		return nil, refuse(CodeInvalidName, "groups go %d levels deep at most", MaxDepth)
	}
	if s.Protected.Covers(full) {
		x := refuse(CodeProtected, "%s is protected and cannot be created or changed here", full)
		x.Name = full
		return nil, x
	}
	if parent.Name != "" && Reserved(parent.Name) {
		return nil, reservedRefusal(parent.Name, "nothing can be created inside it")
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return nil, ref
	}
	if wd.declared.HasGroup(full) {
		return nil, declaredRefusal(full, wd.declared.GroupBy(full), full)
	}
	return &plan{group: full, exec: func(ctx context.Context) (int, any, error) {
		g, err := s.Provider.CreateGroup(ctx, parent.ID, parent.Name, in.Name, in.Description)
		if err != nil {
			return 0, nil, err
		}
		j := s.shape(wd, g)
		n := 0
		j.People = &n
		return http.StatusCreated, j, nil
	}}, nil
}

func (s *Service) describe(c *call) (*plan, *Refusal) {
	var in describeRequest
	if ref := decodeBody(c, &in); ref != nil {
		return nil, ref
	}
	if in.Description == nil {
		return nil, refuse(CodeBadRequest, "the body is {\"description\": \"...\"}")
	}
	if !s.Provider.Capabilities().Descriptions {
		return nil, refuse(CodeBadRequest, "this identity provider keeps no description for a group")
	}
	if !DescriptionOK(*in.Description) {
		return nil, refuse(CodeBadRequest, "a description has at most %d characters", MaxDescription)
	}
	g, ref := s.fetchToChange(c)
	if ref != nil {
		return nil, ref
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return nil, ref
	}
	if ref := s.guard(g, wd, "change the description", true); ref != nil {
		return nil, ref
	}
	return &plan{group: g.Name, exec: func(ctx context.Context) (int, any, error) {
		if err := s.Provider.SetDescription(ctx, g.ID, *in.Description); err != nil {
			return 0, nil, err
		}
		g.Description = *in.Description
		return http.StatusOK, s.shape(wd, g), nil
	}}, nil
}

// inUse names everything that holds the group, or anything inside it: role bindings, cluster role bindings,
// sign-in rules and groups inside. Keycloak deletes the whole subtree, so the walk goes down all of it, and an
// unreadable level is an error: "in use by a group inside" is never skipped.
func (s *Service) inUse(ctx context.Context, g Group, wd *world) ([]Cause, error) {
	rules, err := s.Provider.Rules(ctx)
	if err != nil {
		return nil, err
	}
	var causes []Cause
	seen := 0
	var walk func(x Group, top bool) error
	walk = func(x Group, top bool) error {
		if seen++; seen > 2000 {
			return ErrUnavailable
		}
		for _, b := range wd.bindingsOf(x.Name) {
			causes = append(causes, Cause{Reason: b.Kind, Field: b.Field(), Message: b.Kind + " " + b.Field() + " names " + x.Name})
		}
		for _, r := range rules {
			if r.Group == x.Name {
				causes = append(causes, Cause{Reason: "Rule", Field: r.Provider, Message: ruleSentence(r)})
			}
		}
		kids, err := s.Provider.Children(ctx, x.ID)
		if err != nil {
			return err
		}
		for _, k := range kids {
			causes = append(causes, Cause{Reason: "Group", Field: k.Name, Message: k.Name + " is inside " + x.Name})
			if err := walk(k, false); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(g, true); err != nil {
		return nil, err
	}
	return causes, nil
}

// ruleSentence is the Rule cause's message, exactly as in the contract: the conditions ("department = orders",
// several joined with " and "), "everyone", or "a rule of another kind". The page puts its own sentence around it.
func ruleSentence(r Rule) string {
	switch r.Match {
	case MatchEveryone:
		return "everyone"
	case MatchOther:
		return "a rule of another kind"
	}
	var cs []string
	for _, c := range r.Conditions {
		cs = append(cs, c.Attribute+" = "+c.Value)
	}
	return strings.Join(cs, " and ")
}

func (s *Service) remove(c *call) (*plan, *Refusal) {
	pv := c.r.URL.Query().Get("people")
	want, err := strconv.Atoi(pv)
	if pv == "" || err != nil || want < 0 || want > CountCap {
		return nil, refuse(CodeBadRequest, "people is the number of people you saw in the group, 0 to %d", CountCap)
	}
	g, ref := s.fetchToChange(c)
	if ref != nil {
		return nil, ref
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return nil, ref
	}
	if ref := s.guard(g, wd, "remove it", true); ref != nil {
		return nil, ref
	}
	causes, err := s.inUse(c.ctx, g, wd)
	if err != nil {
		return nil, s.unavailable(err, "what uses the group")
	}
	if len(causes) > 0 {
		x := refuse(CodeInUse, "%s is in use and cannot be deleted", g.Name)
		x.Name, x.Causes = g.Name, causes
		return nil, x
	}
	// Everybody is read first, by id and username: the audit trail names each person who loses the group. If they
	// cannot all be read nothing is deleted; more than CountCap people is refused.
	people, tooMany, err := s.allPeople(c.ctx, g.ID)
	if err != nil {
		return nil, s.unavailable(err, "the people of the group")
	}
	if tooMany {
		return nil, tooManyPeople(g)
	}
	if len(people) > want {
		return nil, peopleChanged(g, len(people))
	}
	return &plan{group: g.Name, affected: people, exec: func(ctx context.Context) (int, any, error) {
		if ref := s.joinedSince(ctx, g, people); ref != nil {
			return 0, nil, ref
		}
		if err := s.Provider.DeleteGroup(ctx, g.ID); err != nil && !isErr(err, ErrNotFound) {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	}}, nil
}

func tooManyPeople(g Group) *Refusal {
	x := refuse(CodeTooManyPeople, "%s has more than %d people and cannot be deleted here: take people out first", g.Name, CountCap)
	x.Name = g.Name
	return x
}

func peopleChanged(g Group, now int) *Refusal {
	x := refuse(CodePeopleChanged, "people joined the group since you looked")
	x.Name, x.Causes = g.Name, []Cause{{Reason: "FieldValueInvalid", Field: "people", Message: strconv.Itoa(now)}}
	return x
}

// joinedSince reads the people once more, right before the deletion, and refuses when somebody is there whom the records of
// the deletion do not name. Changes of this service wait for their turn; one made directly at the identity provider, or by a
// controller, does not. Somebody who left since is no reason to refuse. What is added after this read goes with the group.
func (s *Service) joinedSince(ctx context.Context, g Group, named []Person) *Refusal {
	now, tooMany, err := s.allPeople(ctx, g.ID)
	switch {
	case isErr(err, ErrNotFound):
		return nil // gone already: the deletion finds the same
	case err != nil:
		return s.unavailable(err, "the people of the group")
	case tooMany:
		return tooManyPeople(g)
	}
	known := make(map[string]bool, len(named))
	for _, p := range named {
		known[p.ID] = true
	}
	for _, p := range now {
		if !known[p.ID] {
			return peopleChanged(g, len(now))
		}
	}
	return nil
}

// allPeople reads every person of the group (at most CountCap; tooMany when there are more).
func (s *Service) allPeople(ctx context.Context, id string) ([]Person, bool, error) {
	var all []Person
	after := ""
	for {
		page, next, err := s.Provider.People(ctx, id, after, 500)
		if err != nil {
			return nil, false, err
		}
		for _, p := range page {
			if p.ID == "" || p.Username == "" {
				return nil, false, fmt.Errorf("%w: a person without an id or a username", ErrUnavailable)
			}
			all = append(all, p)
			if len(all) > CountCap {
				return nil, true, nil
			}
		}
		if next == "" || len(page) == 0 {
			return all, false, nil
		}
		after = next
	}
}

func (s *Service) addPerson(c *call) (*plan, *Refusal) {
	var in addPersonRequest
	if ref := decodeBody(c, &in); ref != nil {
		return nil, ref
	}
	if in.Username == "" || len(in.Username) > 255 {
		return nil, refuse(CodeBadRequest, "the body is {\"username\": \"...\"}")
	}
	g, ref := s.fetchToChange(c)
	if ref != nil {
		return nil, ref
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return nil, ref
	}
	ref = s.guard(g, wd, "", false)
	if ref == nil && Reserved(g.Name) {
		ref = reservedRefusal(g.Name, "nobody can be added to it; people can only be taken out")
	}
	if ref != nil {
		s.noteWho(c, ref, func(ctx context.Context) (Person, error) { return s.Provider.FindPerson(ctx, in.Username) })
		return nil, ref
	}
	p, err := s.Provider.FindPerson(c.ctx, in.Username)
	if err != nil {
		if isErr(err, ErrPersonNotFound) {
			x := refuse(CodePersonNotFound, "no person signs in as %s", in.Username)
			x.Name = g.Name
			return nil, x
		}
		return nil, s.unavailable(err, "the person")
	}
	if in.PersonID != "" && in.PersonID != p.ID {
		x := refuse(CodePersonChanged, "%s signs in to another account now than the one asked for; nothing was changed", p.Username)
		x.Name, x.person, x.personID = g.Name, p.Username, p.ID
		return nil, x
	}
	if s.Settings.RefuseDisabled && p.Disabled {
		x := refuse(CodePersonDisabled, "%s is disabled, so they cannot be added to a group", p.Username)
		x.Name, x.person, x.personID = g.Name, p.Username, p.ID
		x.Causes = []Cause{{Reason: "PersonDisabled", Field: "username", Message: x.Sentence}}
		return nil, x
	}
	// Read before anything is recorded: adding somebody who is in the group is no change, so nothing is written or recorded.
	member, err := s.Provider.MemberOf(c.ctx, p.ID, g.ID)
	if err != nil {
		return nil, s.unavailable(err, "the groups of the person")
	}
	answer := func(ctx context.Context) personJSON {
		at := atStays
		if m, err := s.atNextSignIn(ctx, g.Name, []string{p.ID}); err == nil {
			at = m[p.ID]
		}
		return personJSON{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName, AtNextSignIn: at,
			Removable: !wd.declared.HasMembership(g.Name, p.Username), AlreadyMember: member}
	}
	return &plan{group: g.Name, person: p.Username, personID: p.ID, unchanged: member, exec: func(ctx context.Context) (int, any, error) {
		if !member {
			if err := s.Provider.AddPerson(ctx, g.ID, p.ID); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusOK, answer(ctx), nil
	}}, nil
}

func (s *Service) removePerson(c *call) (*plan, *Refusal) {
	g, ref := s.fetchToChange(c)
	if ref != nil {
		return nil, ref
	}
	wd, ref := s.readWorld(c.ctx)
	if ref != nil {
		return nil, ref
	}
	pid := c.r.PathValue("personId")
	if ref := s.guard(g, wd, "", false); ref != nil {
		s.noteWho(c, ref, func(ctx context.Context) (Person, error) { return s.Provider.PersonByID(ctx, pid) })
		return nil, ref
	}
	if !ValidID(pid) {
		x := refuse(CodePersonNotFound, "no such person")
		x.Name = g.Name
		return nil, x
	}
	p, err := s.Provider.PersonByID(c.ctx, pid)
	if err == nil && (p.ID != pid || p.Username == "") {
		err = ErrUnavailable
	}
	if err != nil {
		if isErr(err, ErrPersonNotFound) {
			x := refuse(CodePersonNotFound, "no such person")
			x.Name = g.Name
			return nil, x
		}
		return nil, s.unavailable(err, "the person")
	}
	if wd.declared.HasMembership(g.Name, p.Username) {
		ref := declaredRefusal("this membership of "+g.Name, wd.declared.MembershipBy(g.Name, p.Username), g.Name)
		ref.person, ref.personID = p.Username, p.ID
		return nil, ref
	}
	objs, err := s.Cluster.Memberships(c.ctx, g.Name, p.Username)
	if err != nil {
		return nil, s.unavailable(err, "the membership objects")
	}
	return &plan{group: g.Name, person: p.Username, personID: p.ID, exec: func(ctx context.Context) (int, any, error) {
		// The access request's own object goes first: left in place, its controller would put the person back.
		ended := 0
		for _, o := range objs {
			if err := s.Cluster.End(ctx, o); err != nil {
				if ended > 0 || endUnknown(err) {
					return 0, nil, partly(err)
				}
				if apierrors.IsConflict(err) {
					// Another object of the name: somebody gave the membership again. It is not what was looked at.
					return 0, nil, refuse(CodeMembership, "the membership was changed in the meantime; nothing was changed")
				}
				return 0, nil, err
			}
			ended++
		}
		if err := s.Provider.RemovePerson(ctx, g.ID, p.ID); err != nil {
			if ended > 0 {
				// Half done: the objects are ended, the person is still in the group, and the access request's
				// controller may take the person out itself. Repeating the call finishes the removal.
				s.Log.Warn("groups: the access request memberships were ended but the removal from the group failed; repeat the call to finish", "group", g.Name, "ended", ended, "error", err.Error())
				return 0, nil, partly(err)
			}
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	}}, nil
}

// partly: something was changed (or may have been) and the rest failed, so "nothing was changed" is not true.
func partly(err error) error {
	if errors.Is(err, ErrOutcomeUnknown) {
		return err
	}
	return fmt.Errorf("%w: %w: %v", ErrUnavailable, ErrOutcomeUnknown, err)
}

// noteWho looks the person up for the audit record of a refusal of a change to a group's people (protected, reserved,
// declared, ...), so that the record says who should have been added or taken out: the library requires the person's id
// on every such refusal that is not one of the early ones (not an administrator, human required, ...). The refusal itself never changes: a person who does not exist, or a
// provider that does not answer, only leaves the person out of the record.
//
// Only what was found is recorded: a person who does not exist, or a provider that does not answer, leaves the person
// out of the record (what was typed is not a fact).
func (s *Service) noteWho(c *call, ref *Refusal, find func(context.Context) (Person, error)) {
	if id := c.r.PathValue("personId"); id != "" && !ValidID(id) {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, 3*time.Second)
	defer cancel()
	p, err := find(ctx)
	if err != nil || p.ID == "" || p.Username == "" {
		return
	}
	ref.person, ref.personID = p.Username, p.ID
}
