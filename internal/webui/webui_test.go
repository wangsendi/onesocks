package webui

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
)

func TestEmbeddedResources(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("public UI request reached the protected API")
		w.WriteHeader(http.StatusUnauthorized)
	})
	handler := New(api)
	type asset struct{ urlPath, file string }
	candidates := []asset{{"/", "dist/index.html"}}
	err := fs.WalkDir(assets, "dist/assets", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			candidates = append(candidates, asset{"/assets/" + strings.TrimPrefix(name, "dist/assets/"), name})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("no built UI assets embedded (run `make ui` first): %v", err)
	}
	if len(candidates) < 2 {
		t.Fatal("expected index.html plus hashed bundles under dist/assets")
	}
	for _, asset := range candidates {
		t.Run(asset.urlPath, func(t *testing.T) {
			body, err := assets.ReadFile(asset.file)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, asset.urlPath, nil))
			if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) == "" || recorder.Body.String() != string(body) {
				t.Fatalf("embedded resource: status=%d, body length=%d", recorder.Code, recorder.Body.Len())
			}
			if recorder.Header().Get("Content-Type") != mime.TypeByExtension(path.Ext(asset.file)) || recorder.Header().Get("X-Content-Type-Options") != "nosniff" || recorder.Header().Get("Cache-Control") != "no-cache" {
				t.Fatalf("static resource headers: %v", recorder.Header())
			}
			head := httptest.NewRecorder()
			handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, asset.urlPath, nil))
			if head.Code != http.StatusOK || head.Body.Len() != 0 {
				t.Fatalf("HEAD status=%d, body=%q", head.Code, head.Body.String())
			}
		})
	}
}

func TestBundleGzipAndETag(t *testing.T) {
	handler := New(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("public UI request reached the protected API")
	}))
	var bundle string
	err := fs.WalkDir(assets, "dist/assets", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasSuffix(name, ".js") {
			bundle = "/assets/" + strings.TrimPrefix(name, "dist/assets/")
		}
		return nil
	})
	if err != nil || bundle == "" {
		t.Fatalf("no JavaScript bundle embedded (run `make ui` first): %v", err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, bundle, nil)
	request.Header.Set("Accept-Encoding", "gzip")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("bundle not gzipped: status=%d, headers=%v", recorder.Code, recorder.Header())
	}
	etag := recorder.Header().Get("ETag")
	if etag == "" {
		t.Fatal("bundle response is missing an ETag")
	}

	// A real server clones the handler headers at WriteHeader time, so a stale
	// pre-gzip Content-Length would truncate the compressed body in flight.
	source, err := assets.ReadFile("dist" + bundle)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	liveRequest := httptest.NewRequest(http.MethodGet, server.URL+bundle, nil)
	liveRequest.Header.Set("Accept-Encoding", "gzip")
	live, err := transport.RoundTrip(liveRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Body.Close()
	if live.Header.Get("Content-Encoding") != "gzip" || live.ContentLength > 0 {
		t.Fatalf("live bundle headers: encoding=%q, declared length=%d", live.Header.Get("Content-Encoding"), live.ContentLength)
	}
	compressed, err := io.ReadAll(live.Body)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("compressed body is not valid gzip: %v", err)
	}
	decoded, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(decoded, source) {
		t.Fatalf("compressed body does not decode to the embedded bundle: %v", err)
	}

	for _, value := range []string{etag, "W/" + etag} {
		revalidated := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, bundle, nil)
		request.Header.Set("If-None-Match", value)
		handler.ServeHTTP(revalidated, request)
		if revalidated.Code != http.StatusNotModified || revalidated.Body.Len() != 0 {
			t.Fatalf("If-None-Match %q: status=%d, body=%q", value, revalidated.Code, revalidated.Body.String())
		}
	}

	stale := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, bundle, nil)
	request.Header.Set("If-None-Match", `"stale"`)
	handler.ServeHTTP(stale, request)
	if stale.Code != http.StatusOK || stale.Header().Get("Content-Encoding") != "" {
		t.Fatalf("stale validator must return the full response: status=%d, headers=%v", stale.Code, stale.Header())
	}
}

func TestAPIRequestsPassThroughUnchanged(t *testing.T) {
	type contextKey struct{}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions, "CUSTOM"} {
		for _, requestPath := range []string{"/api", "/api/nodes?subscription_id=one%2Ftwo", "/api//raw/../path?value=a%23b"} {
			for _, token := range []string{"", "wrong", "admin-secret"} {
				t.Run(method+" "+requestPath+" "+token, func(t *testing.T) {
					request := httptest.NewRequest(method, requestPath, strings.NewReader("original body"))
					request = request.WithContext(context.WithValue(request.Context(), contextKey{}, "kept"))
					if token != "" {
						request.Header.Set("Authorization", "Bearer "+token)
					}
					called := false
					api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						called = true
						if r != request || r.Context().Value(contextKey{}) != "kept" || r.Method != method || r.RequestURI != requestPath {
							t.Fatal("API request was replaced, normalized, or lost its context")
						}
						w.Header().Set("X-API-Response", "unchanged")
						if r.Header.Get("Authorization") != "Bearer admin-secret" {
							w.Header().Set("WWW-Authenticate", "Bearer")
							w.WriteHeader(http.StatusUnauthorized)
							_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
							return
						}
						w.Header().Set("Allow", "GET")
						w.WriteHeader(http.StatusMethodNotAllowed)
						_, _ = w.Write([]byte(`{"error":"method_not_allowed"}`))
					})
					recorder := httptest.NewRecorder()
					New(api).ServeHTTP(recorder, request)
					wantStatus, wantBody := http.StatusUnauthorized, `{"error":"unauthorized"}`
					if token == "admin-secret" {
						wantStatus, wantBody = http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`
					}
					if !called || recorder.Code != wantStatus || recorder.Body.String() != wantBody || recorder.Header().Get("X-API-Response") != "unchanged" {
						t.Fatalf("API response changed: status=%d, body=%q, headers=%v", recorder.Code, recorder.Body.String(), recorder.Header())
					}
					if token == "admin-secret" && recorder.Header().Get("Allow") != "GET" {
						t.Fatal("API Allow header was changed")
					}
				})
			}
		}
	}
}

func TestUnknownStaticPathsDoNotFallBackToHTMLOrAPI(t *testing.T) {
	handler := New(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("unknown static path reached API")
	}))
	for _, requestPath := range []string{"/unknown", "/assets/unknown.js", "/assets/", "/ui/config", "/ui/config/", "/apix", "/index.html"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, requestPath, nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d, want 404", requestPath, recorder.Code)
		}
	}
}
