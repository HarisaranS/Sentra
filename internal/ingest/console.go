package ingest

import (
	"embed"
	"net/http"
)

//go:embed console/*
var consoleAssets embed.FS

func mountConsole(mux *http.ServeMux) {
	for route, asset := range map[string]string{
		"GET /{$}": "index.html", "GET /console.css": "console.css", "GET /console.js": "console.js",
	} {
		mux.HandleFunc(route, func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			http.ServeFileFS(w, req, consoleAssets, "console/"+asset)
		})
	}
}
