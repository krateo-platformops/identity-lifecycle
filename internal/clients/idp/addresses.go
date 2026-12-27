package idp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// An AddressList says which identity provider addresses the controller uses for a resource that names one itself
// (spec.identityProvider of a UserLifecycle, a GroupMembership or an AgentRegistrationCleanup), and which client Secret goes
// with each (chart: identityProvider.allowedAddresses). Empty: every resource is used as it is.
type AddressList []AllowedAddress

// An AllowedAddress is one entry of an AddressList.
type AllowedAddress struct {
	// BaseURL of the identity provider: https, or http when the entry says http.
	BaseURL string `json:"baseURL"`
	// Realm, when set, is the one realm the entry is for; empty: every realm.
	Realm string `json:"realm,omitempty"`
	// SecretRef is the client Secret that is used with this address.
	SecretRef AllowedSecret `json:"secretRef"`
	// InsecureAllowed: a resource may set insecure: true with this entry.
	InsecureAllowed bool `json:"insecureAllowed,omitempty"`
}

// AllowedSecret names a Secret.
type AllowedSecret struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Key, when set, is the one key of the Secret that may be used; empty: any key.
	Key string `json:"key,omitempty"`
}

// AddressUse is what a resource asks for.
type AddressUse struct {
	BaseURL, Realm              string
	SecretNamespace, SecretName string
	SecretKey                   string
	Insecure                    bool
}

// NotListedError says which part of an AddressUse no entry of the list has.
type NotListedError struct{ part string }

func (e *NotListedError) Error() string {
	return e.part + " of spec.identityProvider is not in identityProvider.allowedAddresses of the controller's settings"
}

// IsNotListed: err says that the list does not have what the resource asks for.
func IsNotListed(err error) bool {
	var n *NotListedError
	return errors.As(err, &n)
}

// OtherNamespaceError: the client Secret a resource names is in another namespace than the resource, where only its own is used.
type OtherNamespaceError struct{}

func (*OtherNamespaceError) Error() string {
	return "the clientSecretRef of spec.identityProvider names a Secret in another namespace than the object's own, and the controller's settings (identityProvider.ownNamespaceSecretOnly) allow only its own"
}

// OwnNamespaceSecret refuses, when only is set, a Secret of another namespace than the object's.
func OwnNamespaceSecret(only bool, objectNamespace, secretNamespace string) error {
	if only && secretNamespace != objectNamespace {
		return &OtherNamespaceError{}
	}
	return nil
}

// IsRefused: err says that the settings do not let the controller use what the resource asks for.
func IsRefused(err error) bool {
	var other *OtherNamespaceError
	return IsNotListed(err) || errors.As(err, &other)
}

// ParseAddressList reads the list from its JSON form and refuses an entry that could never be used as written. An empty string is
// an empty list.
func ParseAddressList(raw string) (AddressList, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var list AddressList
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("cannot read the allowed identity provider addresses: %w", err)
	}
	for i, a := range list {
		if _, ok := parseAddress(a.BaseURL); !ok {
			return nil, fmt.Errorf("allowed identity provider address %d: baseURL must be an http or https URL with an ASCII host and without user info, query or fragment", i)
		}
		if a.SecretRef.Namespace == "" || a.SecretRef.Name == "" {
			return nil, fmt.Errorf("allowed identity provider address %d: secretRef.namespace and secretRef.name are required", i)
		}
	}
	return list, nil
}

// Use is the base URL to call for what a resource asks for. With an empty list it is the resource's own. Otherwise it is the base
// URL as the matching entry writes it, so that what is called is what is listed; with no matching entry it is a NotListedError.
func (l AddressList) Use(u AddressUse) (string, error) {
	if len(l) == 0 {
		return u.BaseURL, nil
	}
	want, ok := parseAddress(u.BaseURL)
	if !ok {
		return "", &NotListedError{part: "the baseURL"}
	}
	// The part named is the first one that no entry has, among the entries that have all the parts before it.
	part, rank := "the baseURL", 0
	for _, a := range l {
		have, ok := parseAddress(a.BaseURL)
		var missing string
		var r int
		switch {
		case !ok || have != want:
			continue
		case a.Realm != "" && a.Realm != u.Realm:
			missing, r = "the realm (with this baseURL)", 1
		case a.SecretRef.Namespace != u.SecretNamespace || a.SecretRef.Name != u.SecretName:
			missing, r = "the clientSecretRef (with this baseURL and realm)", 2
		case a.SecretRef.Key != "" && a.SecretRef.Key != u.SecretKey:
			missing, r = "the clientSecretRef.key (with this Secret)", 3
		case u.Insecure && !a.InsecureAllowed:
			missing, r = "insecure: true (with this entry)", 4
		default:
			return a.BaseURL, nil
		}
		if r > rank {
			part, rank = missing, r
		}
	}
	return "", &NotListedError{part: part}
}

// address is a base URL as it is compared: scheme, host without case, port with the scheme's default filled in, and path without
// its trailing slash.
type address struct{ scheme, host, port, path string }

func parseAddress(raw string) (address, bool) {
	// "?" and "#" with nothing after them leave no trace in the parsed URL, and the calls' paths are appended to the string.
	if strings.ContainsAny(raw, "?#") {
		return address{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return address{}, false
	}
	host := u.Hostname()
	// ASCII only: a host in another script is written in its ASCII form (punycode), in the list and in the resource.
	if host == "" || strings.IndexFunc(host, func(r rune) bool { return r > 0x7e || r <= ' ' || r == '%' }) >= 0 {
		return address{}, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return address{scheme: u.Scheme, host: strings.ToLower(host), port: port, path: strings.TrimSuffix(u.EscapedPath(), "/")}, true
}
