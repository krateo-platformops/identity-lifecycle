package serve

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Bearer is the request's bearer token, "" when it has none.
func Bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return strings.TrimSpace(h[len(p):])
	}
	return ""
}

// WriteJSON writes v as the answer; no answer of these services may be stored by anything on the way.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// A Cause is one entry of a refusal's details.causes.
type Cause struct {
	Reason  string `json:"reason"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// StatusDetails is the details of a Status.
type StatusDetails struct {
	Name   string  `json:"name,omitempty"`
	Kind   string  `json:"kind"`
	Causes []Cause `json:"causes,omitempty"`
}

// Status is a refusal as a Kubernetes Status, so that the portal's backend passes it on unchanged.
type Status struct {
	Kind       string         `json:"kind"`
	APIVersion string         `json:"apiVersion"`
	Metadata   map[string]any `json:"metadata"`
	Status     string         `json:"status"`
	Code       int            `json:"code"`
	Reason     string         `json:"reason"`
	Message    string         `json:"message"`
	Details    StatusDetails  `json:"details"`
}

// Failure is the Status of a refusal.
func Failure(code int, reason, message string, details StatusDetails) Status {
	return Status{Kind: "Status", APIVersion: "v1", Metadata: map[string]any{}, Status: "Failure",
		Code: code, Reason: reason, Message: message, Details: details}
}

// Write writes the Status; retryAfter (seconds) is sent when above 0, and a 401 names the scheme.
func (s Status) Write(w http.ResponseWriter, retryAfter int) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	if s.Code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	WriteJSON(w, s.Code, s)
}
