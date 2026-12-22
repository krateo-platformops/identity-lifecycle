package keycloak

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/groups"
)

type kcIdP struct {
	Alias       string `json:"alias"`
	DisplayName string `json:"displayName"`
	Config      struct {
		SyncMode string `json:"syncMode"`
	} `json:"config"`
}

type kcMapper struct {
	Name                   string            `json:"name"`
	IdentityProviderMapper string            `json:"identityProviderMapper"`
	Config                 map[string]string `json:"config"`
}

// Mapper types that put people into a group.
const (
	mapOIDC     = "oidc-advanced-group-idp-mapper"
	mapSAML     = "saml-advanced-group-idp-mapper"
	mapHardcode = "oidc-hardcoded-group-idp-mapper"
)

// Rules implements groups.Provider: one call for the sign-in providers and one per provider for its mappers.
// A mapper that names a group but is not understood (another type, claims that do not parse) is returned as
// MatchOther without conditions: it may put anybody there, so it blocks the deletion. A failed call is an error,
// never an empty list.
func (p *Provider) Rules(ctx context.Context) ([]groups.Rule, error) {
	var idps []kcIdP
	if _, _, err := p.do(ctx, http.MethodGet, "/identity-provider/instances", nil, nil, &idps); err != nil {
		return nil, err
	}
	var out []groups.Rule
	for _, i := range idps {
		var ms []kcMapper
		if _, _, err := p.do(ctx, http.MethodGet, "/identity-provider/instances/"+esc(i.Alias)+"/mappers", nil, nil, &ms); err != nil {
			return nil, err
		}
		for _, m := range ms {
			r, ok := rule(i, m)
			if ok {
				out = append(out, r)
			}
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Group < out[b].Group })
	return out, nil
}

func rule(i kcIdP, m kcMapper) (groups.Rule, bool) {
	g := m.Config["group"]
	if g == "" {
		return groups.Rule{}, false
	}
	if !strings.HasPrefix(g, "/") {
		g = "/" + g
	}
	r := groups.Rule{Group: g, Provider: i.Alias, ProviderName: i.DisplayName, Decides: decides(m.Config["syncMode"], i.Config.SyncMode)}
	if r.ProviderName == "" {
		r.ProviderName = i.Alias
	}
	switch m.IdentityProviderMapper {
	case mapHardcode:
		r.Match = groups.MatchEveryone
		return r, true
	case mapOIDC, mapSAML:
		raw, regex := m.Config["claims"], m.Config["are.claim.values.regex"]
		if m.IdentityProviderMapper == mapSAML {
			raw, regex = m.Config["attributes"], m.Config["are.attribute.values.regex"]
		}
		var kv []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		}
		if raw == "" || json.Unmarshal([]byte(raw), &kv) != nil || len(kv) == 0 {
			r.Match = groups.MatchOther
			return r, true
		}
		for _, c := range kv {
			r.Conditions = append(r.Conditions, groups.Condition{Attribute: c.Key, Value: c.Value})
		}
		r.Match = groups.MatchExact
		if regex == "true" {
			r.Match = groups.MatchPattern
		}
		return r, true
	}
	r.Match = groups.MatchOther
	return r, true
}

// decides: the rule is applied at every sign-in. FORCE on the mapper, or INHERIT with the provider on FORCE.
func decides(mapper, idp string) bool {
	switch strings.ToUpper(mapper) {
	case "FORCE":
		return true
	case "INHERIT", "":
		return strings.EqualFold(idp, "FORCE")
	}
	return false
}
