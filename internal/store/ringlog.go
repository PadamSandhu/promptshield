package store

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/padamsandhu/promptshield/internal/model"
)

type RingLog struct {
	mu       sync.RWMutex
	capacity int
	events   []model.AuditEvent
	seq      atomic.Uint64
	metrics  model.AuditMetrics
}

func NewRingLog(capacity int) *RingLog {
	if capacity <= 0 {
		capacity = 500
	}
	return &RingLog{
		capacity: capacity,
		events:   make([]model.AuditEvent, 0, capacity),
	}
}

func (r *RingLog) Record(kind string, verdict model.Verdict, score int, families []string, summary string, latencyMicros int64, canaryLeakCount int) model.AuditEvent {
	idNum := r.seq.Add(1)
	evt := model.AuditEvent{
		ID:            fmt.Sprintf("evt_%06d", idNum),
		Timestamp:     time.Now().UTC(),
		Kind:          kind,
		Verdict:       verdict,
		Score:         score,
		Families:      append([]string(nil), families...),
		Summary:       summary,
		LatencyMicros: latencyMicros,
	}

	r.mu.Lock()
	r.metrics.TotalScans++
	switch verdict {
	case model.VerdictBlock:
		r.metrics.BlockedCount++
	case model.VerdictSanitize:
		r.metrics.SanitizedCount++
	default:
		r.metrics.AllowedCount++
	}
	r.metrics.CanaryLeaks += canaryLeakCount

	if len(r.events) >= r.capacity {
		copy(r.events, r.events[1:])
		r.events[len(r.events)-1] = evt
	} else {
		r.events = append(r.events, evt)
	}
	r.mu.Unlock()

	return evt
}

func (r *RingLog) Snapshot(limit int) model.EventsResponse {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if limit <= 0 || limit > len(r.events) {
		limit = len(r.events)
	}
	out := make([]model.AuditEvent, 0, limit)
	for i := len(r.events) - 1; i >= len(r.events)-limit; i-- {
		out = append(out, r.events[i])
	}
	return model.EventsResponse{
		Metrics: r.metrics,
		Events:  out,
	}
}
