package web

import (
	_ "embed"
	"log/slog"
	"net/http"
	"strconv"
)

//go:embed openapi.json
var readOpenAPI []byte

func registerOpenAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/openapi.json", serveOpenAPI)
}

func serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	values, err := parseFindingsAPIValues(r.URL.RawQuery, "download")
	if err != nil || (values.Has("download") && values.Get("download") != "1") {
		findingsAPIError(w, http.StatusBadRequest, "invalid_query")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(readOpenAPI)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if values.Has("download") {
		w.Header().Set("Content-Disposition", `attachment; filename="devsecops-read-api.json"`)
	}
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(readOpenAPI); err != nil {
		slog.ErrorContext(r.Context(), "OpenAPI response write failed", "error", err)
	}
}
