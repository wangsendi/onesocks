package webui

import (
	"compress/gzip"
	"net/http"
	"strings"
	"sync"
)

// gzipExcludes lists content types whose bodies are already compressed or
// tiny; everything this application serves otherwise is text and compresses
// well (the node list alone shrinks roughly nine fold).
var gzipExcludes = []string{"image/", "video/", "audio/", "font/", "application/octet-stream", "application/wasm", "application/zip", "application/pdf"}

type gzipWriterPool = sync.Pool

var gzipWriters gzipWriterPool = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

// gzipResponse compresses responses for clients that advertise gzip support.
// Writes stream straight through, so chunked endpoints such as the probe
// feed keep their incremental delivery; a handler Flush reaches the client
// immediately. Only responses that actually produce a body are marked as
// encoded, which keeps 204/304 and HEAD replies clean.
func gzipResponse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		g := &gzipResponseWriter{ResponseWriter: w}
		defer g.close()
		next.ServeHTTP(g, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	once      sync.Once
	gz        *gzip.Writer
	excluded  bool
	wroteBody bool
}

func (g *gzipResponseWriter) usable() bool {
	if g.excluded {
		return false
	}
	if contentType := g.Header().Get("Content-Type"); contentType != "" {
		for _, prefix := range gzipExcludes {
			if strings.HasPrefix(contentType, prefix) {
				g.excluded = true
				return false
			}
		}
	}
	return true
}

func (g *gzipResponseWriter) start() {
	if g.excluded || g.gz != nil {
		return
	}
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.Header().Del("Content-Length")
	g.gz = gzipWriters.Get().(*gzip.Writer)
	g.gz.Reset(g.ResponseWriter)
}

// WriteHeader is the last point at which the handler's header map is still
// live: the response writer clones it inside WriteHeader, so both the payload
// encoding decision and the Content-Length retraction must happen here.
// http.ServeContent commits a pre-gzip Content-Length that cannot be retracted
// afterwards, and a client would wait for that many uncompressed bytes and see
// a truncated transfer. Bodyless statuses never produce a compressed stream.
func (g *gzipResponseWriter) WriteHeader(status int) {
	if status == http.StatusNoContent || status == http.StatusNotModified || !g.usable() {
		g.excluded = true
		g.ResponseWriter.WriteHeader(status)
		return
	}
	g.Header().Del("Content-Length")
	g.start()
	g.ResponseWriter.WriteHeader(status)
}

func (g *gzipResponseWriter) Write(data []byte) (int, error) {
	g.wroteBody = true
	g.once.Do(func() {
		if g.usable() {
			g.start()
		}
	})
	if g.gz != nil {
		return g.gz.Write(data)
	}
	return g.ResponseWriter.Write(data)
}

// Flush pushes compressed bytes to the client so streamed feeds arrive
// incrementally even inside the gzip layer.
func (g *gzipResponseWriter) Flush() {
	if g.gz != nil {
		_ = g.gz.Flush()
	}
	if flusher, ok := g.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (g *gzipResponseWriter) close() {
	if g.gz == nil {
		return
	}
	_ = g.gz.Close()
	gzipWriters.Put(g.gz)
	g.gz = nil
	// Bodyless replies must not advertise an encoding they never used.
	if !g.wroteBody {
		g.Header().Del("Content-Encoding")
	}
}
