package idp

import "testing"

func TestAddressListUse(t *testing.T) {
	ref := AllowedSecret{Namespace: "example", Name: "client"}
	list := AddressList{
		{BaseURL: "https://sso.example.com/auth/", SecretRef: ref},
		{BaseURL: "https://one.example.com:8443", Realm: "demo", SecretRef: ref},
		{BaseURL: "http://plain.example.com", SecretRef: ref},
		{BaseURL: "https://lax.example.com", SecretRef: ref, InsecureAllowed: true},
		{BaseURL: "https://two.example.com", SecretRef: AllowedSecret{Namespace: "example", Name: "second"}},
		{BaseURL: "https://key.example.com", SecretRef: AllowedSecret{Namespace: "example", Name: "client", Key: "clientSecret"}},
	}
	ask := func(baseURL string, change ...func(*AddressUse)) AddressUse {
		u := AddressUse{BaseURL: baseURL, Realm: "demo", SecretNamespace: "example", SecretName: "client"}
		for _, f := range change {
			f(&u)
		}
		return u
	}
	realm := func(r string) func(*AddressUse) { return func(u *AddressUse) { u.Realm = r } }
	insecure := func(u *AddressUse) { u.Insecure = true }
	key := func(k string) func(*AddressUse) { return func(u *AddressUse) { u.SecretKey = k } }

	for _, c := range []struct {
		name string
		use  AddressUse
		want string // the listed base URL; "" = not listed
	}{
		{"as written", ask("https://sso.example.com/auth/"), "https://sso.example.com/auth/"},
		{"without the trailing slash", ask("https://sso.example.com/auth"), "https://sso.example.com/auth/"},
		{"another case of scheme and host", ask("HTTPS://SSO.Example.COM/auth"), "https://sso.example.com/auth/"},
		{"the default port written out", ask("https://sso.example.com:443/auth"), "https://sso.example.com/auth/"},
		{"a listed port", ask("https://one.example.com:8443/"), "https://one.example.com:8443"},
		{"an entry that says http", ask("http://plain.example.com:80"), "http://plain.example.com"},
		{"insecure where the entry allows it", ask("https://lax.example.com", insecure), "https://lax.example.com"},
		{"any realm when the entry names none", ask("https://sso.example.com/auth", realm("other")), "https://sso.example.com/auth/"},

		{"the listed key", ask("https://key.example.com", key("clientSecret")), "https://key.example.com"},
		{"any key when the entry names none", ask("https://sso.example.com/auth", key("other")), "https://sso.example.com/auth/"},
		{"another key than the listed one", ask("https://key.example.com", key("other")), ""},

		{"another host", ask("https://other.example.com/auth"), ""},
		{"a longer host", ask("https://sso.example.com.example.org/auth"), ""},
		{"a host with a trailing dot", ask("https://sso.example.com./auth"), ""},
		{"a host that is not ASCII", ask("https://\u212a.example.com"), ""},
		{"http for an https entry", ask("http://sso.example.com/auth"), ""},
		{"https for an http entry", ask("https://plain.example.com"), ""},
		{"another port", ask("https://sso.example.com:8443/auth"), ""},
		{"no port where one is listed", ask("https://one.example.com"), ""},
		{"another path", ask("https://sso.example.com/other"), ""},
		{"a longer path", ask("https://sso.example.com/auth/x"), ""},
		{"a path in another case", ask("https://sso.example.com/Auth"), ""},
		{"two trailing slashes", ask("https://sso.example.com/auth//"), ""},
		{"user info", ask("https://user@sso.example.com/auth"), ""},
		{"a query", ask("https://sso.example.com/auth?a=b"), ""},
		{"an empty query", ask("https://sso.example.com/auth?"), ""},
		{"a fragment", ask("https://sso.example.com/auth#a"), ""},
		{"an empty fragment", ask("https://sso.example.com/auth#"), ""},
		{"no scheme", ask("sso.example.com/auth"), ""},
		{"another realm", ask("https://one.example.com:8443", realm("other")), ""},
		{"another case of the realm", ask("https://one.example.com:8443", realm("Demo")), ""},
		{"another Secret name", ask("https://sso.example.com/auth", func(u *AddressUse) { u.SecretName = "other" }), ""},
		{"another Secret namespace", ask("https://sso.example.com/auth", func(u *AddressUse) { u.SecretNamespace = "other" }), ""},
		{"a listed Secret with another listed address", ask("https://two.example.com"), ""},
		{"a listed address with another entry's Secret", ask("https://sso.example.com/auth", func(u *AddressUse) { u.SecretName = "second" }), ""},
		{"no Secret", ask("https://sso.example.com/auth", func(u *AddressUse) { u.SecretName, u.SecretNamespace = "", "" }), ""},
		{"insecure where the entry does not allow it", ask("https://sso.example.com/auth", insecure), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := list.Use(c.use)
			if c.want == "" {
				if !IsNotListed(err) || got != "" {
					t.Fatalf("want not listed, got %q, %v", got, err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("want %q, got %q, %v", c.want, got, err)
			}
		})
	}
}

func TestAnEmptyAddressListLeavesTheAddress(t *testing.T) {
	for _, raw := range []string{"", "[]", "null"} {
		list, err := ParseAddressList(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if got, err := list.Use(AddressUse{BaseURL: "http://any.example.com/?q", Insecure: true}); err != nil || got != "http://any.example.com/?q" {
			t.Fatalf("%q: got %q, %v", raw, got, err)
		}
	}
}

func TestParseAddressList(t *testing.T) {
	const ref = `"secretRef":{"namespace":"example","name":"client"}`
	for _, c := range []struct {
		name, raw string
		ok        bool
	}{
		{"a full entry", `[{"baseURL":"https://sso.example.com","realm":"demo",` + ref + `,"insecureAllowed":true}]`, true},
		{"not JSON", `https://sso.example.com`, false},
		{"an unknown key", `[{"baseURL":"https://sso.example.com",` + ref + `,"insecure":true}]`, false},
		{"no baseURL", `[{` + ref + `}]`, false},
		{"user info", `[{"baseURL":"https://u:p@sso.example.com",` + ref + `}]`, false},
		{"a query", `[{"baseURL":"https://sso.example.com?a",` + ref + `}]`, false},
		{"another scheme", `[{"baseURL":"ftp://sso.example.com",` + ref + `}]`, false},
		{"no Secret", `[{"baseURL":"https://sso.example.com"}]`, false},
		{"no Secret name", `[{"baseURL":"https://sso.example.com","secretRef":{"namespace":"example"}}]`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseAddressList(c.raw); (err == nil) != c.ok {
				t.Fatalf("ok %v, got %v", c.ok, err)
			}
		})
	}
}
