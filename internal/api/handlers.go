package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/padamsandhu/promptshield/internal/benchmark"
	"github.com/padamsandhu/promptshield/internal/datamark"
	"github.com/padamsandhu/promptshield/internal/firewall"
	"github.com/padamsandhu/promptshield/internal/model"
)

type Handler struct {
	engine    *firewall.Engine
	startedAt time.Time
}

func NewHandler(engine *firewall.Engine) *Handler {
	return &Handler{
		engine:    engine,
		startedAt: time.Now().UTC(),
	}
}

func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "promptshield",
		"version":        "1.0.0",
		"uptime_seconds": int64(time.Since(h.startedAt).Seconds()),
	})
}

func (h *Handler) ScanInput(w http.ResponseWriter, r *http.Request) {
	var req model.ScanInputRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Text == "" {
		writeError(w, http.StatusBadRequest, "text field is required")
		return
	}

	res := h.engine.ScanInput(req, true)
	w.Header().Set("X-PromptShield-Latency-Us", strconv.FormatInt(res.LatencyMicros, 10))
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) ScanOutput(w http.ResponseWriter, r *http.Request) {
	var req model.ScanOutputRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Text == "" {
		writeError(w, http.StatusBadRequest, "text field is required")
		return
	}

	res := h.engine.ScanOutput(req)
	w.Header().Set("X-PromptShield-Latency-Us", strconv.FormatInt(res.LatencyMicros, 10))
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) Spotlight(w http.ResponseWriter, r *http.Request) {
	var req model.SpotlightRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Text == "" {
		writeError(w, http.StatusBadRequest, "text field is required")
		return
	}

	res, err := datamark.Spotlight(req.Text, req.Mode, req.Nonce)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate spotlight nonce")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) MintCanary(w http.ResponseWriter, r *http.Request) {
	var req model.CanaryMintRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tok, err := h.engine.Canaries.Mint(req.SessionID, req.Label, req.Prefix)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to mint canary token")
		return
	}
	writeJSON(w, http.StatusCreated, tok)
}

func (h *Handler) ListCanaries(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"canaries": h.engine.Canaries.List(),
	})
}

func (h *Handler) RevokeCanary(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" || !h.engine.Canaries.Revoke(id) {
		writeError(w, http.StatusNotFound, "canary token not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (h *Handler) RunBenchmark(w http.ResponseWriter, r *http.Request) {
	report := benchmark.RunSuite(h.engine)
	writeJSON(w, http.StatusOK, report)
}

func (h *Handler) Corpus(w http.ResponseWriter, r *http.Request) {
	cases := benchmark.BuiltinCorpus()
	writeJSON(w, http.StatusOK, map[string]any{
		"count": len(cases),
		"cases": cases,
	})
}

func (h *Handler) Events(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, h.engine.Audit.Snapshot(limit))
}

func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
