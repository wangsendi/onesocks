// Package api exposes the local management API.
package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"golang.org/x/sync/semaphore"

	"onesocks/internal/config"
	"onesocks/internal/domain"
)

type Service interface {
	Nodes(subscriptionID string) domain.NodeList
	SetNodesEnabled(context.Context, []string, bool) (int, error)
	SetNodesDetour(context.Context, []string, string) (int, error)
	Subscriptions() []domain.SubscriptionInfo
	RefreshSubscriptions(context.Context, []string) (domain.SubscriptionBatch, error)
	DeleteSubscriptions(context.Context, []string) (int, error)
	Create(context.Context, domain.SubscriptionInput) (domain.MutationResult, error)
	ImportContent(context.Context, string, string) (domain.MutationResult, error)
	Update(context.Context, string, domain.SubscriptionPatch) (domain.MutationResult, error)
	Refresh(context.Context, string) (domain.MutationResult, error)
	Delete(context.Context, string) error
	Probe(context.Context, string, string) (domain.NodeInfo, error)
	RegisterWARP(context.Context, int, string) (domain.MutationResult, error)
	Status() domain.Status
}

type handler struct {
	service    Service
	probeSlots *semaphore.Weighted
}

func New(service Service, cfg config.Config) http.Handler {
	if cfg.ProbeConcurrency <= 0 {
		cfg.ProbeConcurrency = config.DefaultProbeConcurrency
	}
	h := &handler{service: service, probeSlots: semaphore.NewWeighted(int64(cfg.ProbeConcurrency))}
	router := gin.New()
	router.RedirectTrailingSlash = false
	router.HandleMethodNotAllowed = true
	router.Use(requestMiddleware(cfg.APIToken))
	router.NoRoute(func(c *gin.Context) {
		writeError(c, http.StatusNotFound, "not_found", "API endpoint not found")
	})
	router.NoMethod(func(c *gin.Context) {
		writeError(c, http.StatusMethodNotAllowed, "method_not_allowed", "method is not supported for this endpoint")
	})
	router.GET("/api/nodes", func(c *gin.Context) {
		c.JSON(http.StatusOK, service.Nodes(c.Query("subscription_id")))
	})
	router.GET("/api/status", func(c *gin.Context) {
		c.JSON(http.StatusOK, service.Status())
	})
	router.GET("/api/config", func(c *gin.Context) {
		c.JSON(http.StatusOK, cfg)
	})
	router.GET("/api/subscriptions", func(c *gin.Context) {
		items := service.Subscriptions()
		if items == nil {
			items = []domain.SubscriptionInfo{}
		}
		c.JSON(http.StatusOK, struct {
			Items []domain.SubscriptionInfo `json:"items"`
		}{items})
	})
	router.POST("/api/subscriptions", h.create)
	router.POST("/api/subscriptions/import", h.importContent)
	router.POST("/api/subscriptions/refresh", h.refreshBatch)
	router.POST("/api/subscriptions/delete", h.deleteBatch)
	router.POST("/api/nodes/enabled", h.setNodesEnabled)
	router.POST("/api/nodes/detour", h.setNodesDetour)
	router.POST("/api/nodes/probe", h.probeBatch)
	router.POST("/api/warp/register", h.registerWARP)
	router.PATCH("/api/subscriptions/:id", h.update)
	router.DELETE("/api/subscriptions/:id", h.delete)
	router.POST("/api/subscriptions/:id/refresh", h.refresh)
	router.POST("/api/nodes/:id/latency", h.probe("latency"))
	router.POST("/api/nodes/:id/ip-check", h.probe("ip-check"))
	router.POST("/api/nodes/:id/speed", h.probe("speed"))
	return router
}

func requestMiddleware(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Content-Type", "application/json; charset=utf-8")
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		if token != "" && subtle.ConstantTimeCompare([]byte(c.GetHeader("Authorization")), []byte("Bearer "+token)) != 1 {
			c.Header("WWW-Authenticate", "Bearer")
			// Gin sets Allow before middleware when a route rejects the method.
			c.Writer.Header().Del("Allow")
			writeError(c, http.StatusUnauthorized, "unauthorized", "a valid Bearer token is required")
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *handler) create(c *gin.Context) {
	var input domain.SubscriptionInput
	if !decode(c, &input) {
		return
	}
	result, err := h.service.Create(c.Request.Context(), input)
	if err == nil {
		c.Header("Location", "/api/subscriptions/"+result.Subscription.ID)
	}
	respond(c, http.StatusCreated, result, err)
}

// importContent stores pasted node content as a manual subscription. Content
// that parses to zero nodes is a client-side input problem, so unlike the
// fetched-subscription path (where a bad upstream is 422) it reports 400 with
// the parser diagnostics for the dialog to render.
func (h *handler) importContent(c *gin.Context) {
	var input struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if !decode(c, &input) {
		return
	}
	result, err := h.service.ImportContent(c.Request.Context(), input.Name, input.Content)
	if err == nil {
		c.Header("Location", "/api/subscriptions/"+result.Subscription.ID)
	} else {
		var e *domain.Error
		if errors.As(err, &e) && e.Code == "parse_failed" {
			writeError(c, http.StatusBadRequest, e.Code, e.Message)
			return
		}
	}
	respond(c, http.StatusCreated, result, err)
}

func (h *handler) registerWARP(c *gin.Context) {
	var input struct {
		Count int    `json:"count"`
		Name  string `json:"name"`
	}
	if !decode(c, &input) {
		return
	}
	result, err := h.service.RegisterWARP(c.Request.Context(), input.Count, input.Name)
	respond(c, http.StatusOK, result, err)
}

func (h *handler) update(c *gin.Context) {
	var input domain.SubscriptionPatch
	if !decode(c, &input) {
		return
	}
	result, err := h.service.Update(c.Request.Context(), c.Param("id"), input)
	respond(c, http.StatusOK, result, err)
}

func (h *handler) refresh(c *gin.Context) {
	result, err := h.service.Refresh(c.Request.Context(), c.Param("id"))
	respond(c, http.StatusOK, result, err)
}

func (h *handler) delete(c *gin.Context) {
	if err := h.service.Delete(c.Request.Context(), c.Param("id")); err != nil {
		serviceError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

type batchIDs struct {
	IDs []string `json:"ids"`
}

func (h *handler) setNodesEnabled(c *gin.Context) {
	var input struct {
		batchIDs
		// Enabled is a pointer so a request that omits it is rejected instead
		// of silently disabling the whole selection.
		Enabled *bool `json:"enabled"`
	}
	if !decode(c, &input) {
		return
	}
	if input.Enabled == nil {
		writeError(c, http.StatusBadRequest, "invalid_input", "enabled must be true or false")
		return
	}
	updated, err := h.service.SetNodesEnabled(c.Request.Context(), input.IDs, *input.Enabled)
	respond(c, http.StatusOK, struct {
		Updated int `json:"updated"`
	}{Updated: updated}, err)
}

// setNodesDetour chains the selection through the target node. An empty or
// omitted target clears the chain, so unlike the enabled batch there is no
// required field to reject.
func (h *handler) setNodesDetour(c *gin.Context) {
	var input struct {
		batchIDs
		Target string `json:"target"`
	}
	if !decode(c, &input) {
		return
	}
	updated, err := h.service.SetNodesDetour(c.Request.Context(), input.IDs, input.Target)
	respond(c, http.StatusOK, struct {
		Updated int `json:"updated"`
	}{Updated: updated}, err)
}

func (h *handler) refreshBatch(c *gin.Context) {
	var input batchIDs
	if !decode(c, &input) {
		return
	}
	batch, err := h.service.RefreshSubscriptions(c.Request.Context(), input.IDs)
	respond(c, http.StatusOK, batch, err)
}

func (h *handler) deleteBatch(c *gin.Context) {
	var input batchIDs
	if !decode(c, &input) {
		return
	}
	deleted, err := h.service.DeleteSubscriptions(c.Request.Context(), input.IDs)
	respond(c, http.StatusOK, struct {
		Deleted int `json:"deleted"`
	}{Deleted: deleted}, err)
}

func decode(c *gin.Context, value any) bool {
	if err := c.ShouldBindJSON(value); err != nil {
		writeError(c, http.StatusBadRequest, "invalid_input", err.Error())
		return false
	}
	return true
}

func respond(c *gin.Context, status int, result any, err error) {
	if err != nil {
		serviceError(c, err)
		return
	}
	c.JSON(status, result)
}

func serviceError(c *gin.Context, err error) {
	var e *domain.Error
	if errors.As(err, &e) {
		status := http.StatusInternalServerError
		switch e.Code {
		case "invalid_input":
			status = http.StatusBadRequest
		case "not_found":
			status = http.StatusNotFound
		case "conflict":
			status = http.StatusConflict
		case "target_disabled", "cycle_detected":
			status = http.StatusConflict
		case "fetch_failed":
			status = http.StatusBadGateway
		case "parse_failed":
			status = http.StatusUnprocessableEntity
		case "closed":
			status = http.StatusServiceUnavailable
		case "canceled":
			status = http.StatusRequestTimeout
		}
		writeError(c, status, e.Code, e.Message)
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(c, http.StatusGatewayTimeout, "timeout", "operation timed out")
		return
	}
	if errors.Is(err, context.Canceled) {
		writeError(c, http.StatusRequestTimeout, "canceled", "operation was canceled")
		return
	}
	writeError(c, http.StatusInternalServerError, "internal_error", err.Error())
}

func writeError(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}
