package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/probe"

	"github.com/gin-gonic/gin"
)

func (h *handler) probe(kind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		if err := h.probeSlots.Acquire(ctx, 1); err != nil {
			serviceError(c, err)
			return
		}
		defer h.probeSlots.Release(1)
		result, err := h.service.Probe(ctx, c.Param("id"), kind)
		respond(c, http.StatusOK, result, err)
	}
}

// probeResult is one NDJSON line of a batch probe. The frontend parses this
// shape, so field names and omission rules are wire contract.
type probeResult struct {
	ID    string            `json:"id"`
	Node  *domain.NodeInfo  `json:"node,omitempty"`
	Error map[string]string `json:"error,omitempty"`
}

// wireResult maps a finished batch item onto the probeResult wire shape.
func wireResult(item probe.Result) *probeResult {
	result := &probeResult{ID: item.ID, Node: item.Node}
	if item.Err == nil {
		return result
	}
	code := "internal_error"
	var detail *domain.Error
	switch {
	case errors.As(item.Err, &detail):
		code = detail.Code
	case errors.Is(item.Err, context.DeadlineExceeded):
		code = "timeout"
	case errors.Is(item.Err, context.Canceled):
		code = "canceled"
	}
	result.Error = map[string]string{"code": code, "message": item.Err.Error()}
	return result
}

func (h *handler) probeBatch(c *gin.Context) {
	var input struct {
		IDs  []string `json:"ids"`
		Kind string   `json:"kind"`
	}
	if !decode(c, &input) {
		return
	}
	if !probe.ValidKind(input.Kind) {
		writeError(c, http.StatusBadRequest, "invalid_input", "kind must be latency, ip-check or speed")
		return
	}

	// Gin's Flush discards underlying errors. Unwrap it so a failed flush also
	// cancels the batch, including when the JSON itself fit in an HTTP buffer.
	writer := http.ResponseWriter(c.Writer)
	if unwrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter }); ok {
		writer = unwrapper.Unwrap()
	}
	controller := http.NewResponseController(writer)
	encoder := json.NewEncoder(c.Writer)
	write := func(result *probeResult) error {
		// Queueing and probing have no total stream deadline. Limit only the
		// time spent writing each response, so slow readers cannot hold slots.
		if err := controller.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		defer controller.SetWriteDeadline(time.Time{})
		c.Writer.WriteHeaderNow()
		if result != nil {
			if err := encoder.Encode(result); err != nil {
				return err
			}
		}
		return controller.Flush()
	}
	c.Header("Content-Type", "application/x-ndjson; charset=utf-8")
	if err := write(nil); err != nil {
		return
	}

	ctx, cancel := context.WithCancel(c.Request.Context())
	results := make(chan probe.Result)
	done := make(chan struct{})
	go func() {
		defer close(done)
		probe.Batch(ctx, input.IDs, h.probeSlots, func(ctx context.Context, id string) (domain.NodeInfo, error) {
			return h.service.Probe(ctx, id, input.Kind)
		}, results)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-results:
			if !ok || write(wireResult(item)) != nil {
				return
			}
		}
	}
}
