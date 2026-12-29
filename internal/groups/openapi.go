package groups

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/http"

	"github.com/krateo-platformops/identity-lifecycle/internal/openapi"
)

// OpenAPIName is where the document is served, under the service's prefix.
const OpenAPIName = "/openapi.json"

// documentPrefix is the prefix the file is written with: the chart's default.
const documentPrefix = "/identity/v1/groups"

//go:embed openapi.json
var document []byte

// documentAt is the document with its paths under p.
func documentAt(p, version string) []byte {
	q, _ := json.Marshal(p)
	return openapi.WithVersion(bytes.ReplaceAll(document, []byte(`"`+documentPrefix), q[:len(q)-1]), version)
}

// openAPI serves the OpenAPI document, to whoever may read the list of groups.
func (s *Service) openAPI(p string) http.HandlerFunc {
	body := documentAt(p, s.Version)
	s.init()
	return s.readWith(s.docs, RightList, func(w http.ResponseWriter, _ *call) *Refusal {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "private, max-age=300")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(body)
		return nil
	})
}
