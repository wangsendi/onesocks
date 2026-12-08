// Package webui embeds the local management page and forwards API requests.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"
)

// dist is produced by `npm run build --prefix frontend` (see the README). It is
// not committed, so building this package without building the UI first fails
// loudly here instead of serving a stale page.
//
//go:embed dist/*
var assets embed.FS

// etags caches one strong validator per embedded asset so repeat visits get
// a 304 instead of re-downloading the page. Embedded content never changes
// for a given binary, so the file name is a stable cache key.
var etags sync.Map

func assetETag(name string, data []byte) string {
	if tag, ok := etags.Load(name); ok {
		return tag.(string)
	}
	sum := sha256.Sum256(data)
	tag := `"` + hex.EncodeToString(sum[:12]) + `"`
	etags.Store(name, tag)
	return tag
}

func New(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		serveAsset(w, r, "dist/index.html")
	})
	mux.HandleFunc("GET /assets/{file...}", func(w http.ResponseWriter, r *http.Request) {
		serveAsset(w, r, "dist/assets/"+r.PathValue("file"))
	})
	return gzipResponse(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Forward before ServeMux so its path cleaning cannot redirect or alter
		// existing API routes, methods, authentication or request context.
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

func serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	data, err := assets.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", assetETag(name, data))
	if matchesETag(r.Header.Get("If-None-Match"), w.Header().Get("ETag")) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

// matchesETag compares the request validator with the response tag, ignoring
// weak prefixes and honoring wildcard requests.
func matchesETag(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	if ifNoneMatch == "*" {
		return true
	}
	for _, candidate := range strings.Split(ifNoneMatch, ",") {
		if candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/")); candidate == etag {
			return true
		}
	}
	return false
}
