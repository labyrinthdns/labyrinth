package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed ui/dist/*
var uiFS embed.FS

// SPAHandler serves the embedded React SPA, falling back to index.html
// for client-side routing.
func SPAHandler() http.Handler {
	distFS, _ := fs.Sub(uiFS, "ui/dist") // only fails for an invalid path
	fileServer := http.FileServer(http.FS(distFS))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// API and metrics paths are handled by other handlers
		if strings.HasPrefix(path, "/api/") || path == "/metrics" {
			http.NotFound(w, r)
			return
		}

		// Try to serve static file
		if path != "/" {
			// Check if file exists
			cleanPath := strings.TrimPrefix(path, "/")
			if f, err := distFS.Open(cleanPath); err == nil {
				f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		// Fall back to index.html for SPA routing
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
}
