// Package webui serves the compiled React dashboard from the control-plane
// binary. There is no separate web container: the server publishes the
// dashboard and its API on the same origin, so the browser never needs CORS
// configuration and an operator only has to run one program.
package webui

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// embedded is populated by the `webui` build tag, which packages the compiled
// dashboard into the binary. Without the tag the handler reads web/dist from
// disk, which keeps `go test` and a plain `go build` dependency-free.
var embedded fs.FS

// Resolve returns the directory that holds index.html. It accepts an explicit
// path first, then the usual locations for a checkout, a container image and a
// standalone download.
func Resolve(explicit string) string {
	candidates := []string{explicit, os.Getenv("OPENPATCH_WEB_DIR")}
	candidates = append(candidates,
		"web/dist",
		"../web/dist",
		"server/web/dist",
		"/web",
		"/usr/local/share/openpatch/web",
	)
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		info, err := os.Stat(filepath.Join(candidate, "index.html"))
		if err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// Handler serves the dashboard and falls back to index.html for client-side
// routes such as /endpoints or /rings.
func Handler(dir string) http.Handler {
	if embedded != nil {
		return spaHandler(embedded, true)
	}
	root := Resolve(dir)
	if root == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(missingPage))
		})
	}
	return spaHandler(os.DirFS(root), false)
}

func spaHandler(root fs.FS, packaged bool) http.Handler {
	files := http.FileServer(http.FS(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath := path.Clean("/" + r.URL.Path)
		name := strings.TrimPrefix(requestPath, "/")
		if name == "" {
			name = "index.html"
		}
		info, err := fs.Stat(root, name)
		if err != nil || info.IsDir() || name == "index.html" {
			// Unknown paths belong to the single-page app. The React router
			// decides what to show, including a not-found view. Serving "/"
			// avoids FileServer's canonical redirect for /index.html.
			clone := r.Clone(r.Context())
			clone.URL.Path = "/"
			clone.URL.RawPath = ""
			w.Header().Set("Cache-Control", "no-cache")
			files.ServeHTTP(w, clone)
			return
		}
		if strings.HasPrefix(requestPath, "/assets/") {
			// Vite fingerprints asset names, so they can be cached forever.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		if packaged {
			w.Header().Set("X-OpenPatch-Dashboard", "embedded")
		}
		files.ServeHTTP(w, r)
	})
}

const missingPage = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>OpenPatch dashboard is not built</title>
<style>
body{font-family:system-ui,sans-serif;background:#0a0f17;color:#dbe7e4;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:34rem;padding:2rem;border:1px solid #23433d;border-radius:1rem;background:#0f1a24}
code{background:#16242f;padding:.15rem .35rem;border-radius:.3rem;color:#7ee2c1}
</style></head>
<body><main>
<h1>OpenPatch dashboard is not built yet</h1>
<p>The API is running, but the compiled dashboard files were not found.</p>
<p>From the repository root run <code>make web</code>, then start the server
again. With Docker, <code>docker compose up -d --build</code> builds the
dashboard into the server image automatically.</p>
<p>The API health endpoint is available at <code>/api/v1/health</code>.</p>
</main></body></html>`
