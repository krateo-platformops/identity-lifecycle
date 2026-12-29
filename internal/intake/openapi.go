package intake

import (
	_ "embed"
	"net/http"
)

//go:embed openapi.json
var document []byte

// openAPI serves the OpenAPI document of the routes under /request-access/api/v1/. Like the config
// route it takes no sign-in; unlike every other answer it may be cached.
func (s *Server) openAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	if !s.limitedPass(w, r, s.docBuckets) {
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	s.reply(w, http.StatusOK, s.document)
}
