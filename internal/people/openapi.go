package people

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/http"

	"github.com/krateo-platformops/identity-lifecycle/internal/openapi"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// OpenAPIName is where the document is served, under the service's prefix.
const OpenAPIName = "/openapi.json"

// documentPrefix is the prefix the file is written with: the chart's default.
const documentPrefix = "/identity/v1/people"

// requestDeletionPath is the one path of the file that is not always routed.
const requestDeletionPath = "/{id}/request-deletion"

//go:embed openapi.json
var document []byte

// documentAt is the document with its paths under p, and without the request for deletion where that is not offered.
func documentAt(p, version string, deletion bool) ([]byte, error) {
	q, _ := json.Marshal(p)
	out := openapi.WithVersion(bytes.ReplaceAll(document, []byte(`"`+documentPrefix), q[:len(q)-1]), version)
	if deletion {
		return out, nil
	}
	var d map[string]any
	if err := json.Unmarshal(out, &d); err != nil {
		return nil, err
	}
	paths, _ := d["paths"].(map[string]any)
	delete(paths, p+requestDeletionPath)
	return json.Marshal(d)
}

// openAPI serves the OpenAPI document, to whoever may read the list of people.
func (s *Service) openAPI(p string) http.HandlerFunc {
	body, err := documentAt(p, s.Version, s.Settings.AccountDeletion)
	if err != nil {
		// The file is part of the program and a test reads it: this cannot happen to a built program.
		panic(err)
	}
	s.init()
	return s.readWith(s.docs, "list", func(w http.ResponseWriter, _ *http.Request, _ serve.Identity) *refused {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "private, max-age=300")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(body)
		return nil
	})
}
