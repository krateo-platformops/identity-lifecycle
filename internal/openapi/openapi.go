// Package openapi holds what the services share to serve their OpenAPI documents. Each document is a
// hand-written file beside its service (openapi.json, embedded); a test there fails when it and the
// routes, or the Go types of the bodies, differ (package openapitest).
package openapi

import (
	"bytes"
	"encoding/json"
)

// VersionPlaceholder is what a document's info.version holds in its file.
const VersionPlaceholder = "0.0.0-unreleased"

// WithVersion is the document with info.version set to the program's version.
func WithVersion(document []byte, version string) []byte {
	v, _ := json.Marshal(version)
	return bytes.Replace(document, []byte(`"`+VersionPlaceholder+`"`), v, 1)
}
