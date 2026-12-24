package applet

import (
	"math"
	"sync"
	"time"
)

const queryRingSize = 100

// QueryEvent represents one recent DNS lookup kept strictly in RAM.
type QueryEvent struct {
	TS        string  `json:"ts"`
	Domain    string  `json:"domain"`
	QType     string  `json:"qtype"`
	Action    string  `json:"action"` // local | forward | blocked | upstream | error
	Detail    string  `json:"detail"`
	LatencyMS float64 `json:"latency_ms"`
}

// MetricsSnapshot summarizes cumulative counters and rolling latency.
type MetricsSnapshot struct {
	TotalQueries   uint64  `json:"total_queries"`
	LocalHits      uint64  `json:"local_hits"`
	ForwardHits    uint64  `json:"forward_hits"`
	BlockedHits    uint64  `json:"blocked_hits"`
	UpstreamHits   uint64  `json:"upstream_hits"`
	UpstreamErrors uint64  `json:"upstream_errors"`
	AvgLatencyMS   float64 `json:"avg_latency_ms"`
}

type telemetry struct {
	mu             sync.Mutex
	totalQueries   uint64
	localHits      uint64
	forwardHits    uint64
	blockedHits    uint64
	upstreamHits   uint64
	upstreamErrors uint64

	ring  [queryRingSize]QueryEvent
	head  int
	count int
	nowFn func() time.Time
}

func newTelemetry(nowFn func() time.Time) *telemetry {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &telemetry{nowFn: nowFn}
}

func (t *telemetry) record(domain, qtype, action, detail string, latencyMS float64) {
	ev := QueryEvent{
		TS:        t.nowFn().Format("15:04:05"),
		Domain:    domain,
		QType:     qtype,
		Action:    action,
		Detail:    detail,
		LatencyMS: round1(latencyMS),
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.totalQueries++
	switch action {
	case "local":
		t.localHits++
	case "forward":
		t.forwardHits++
	case "blocked":
		t.blockedHits++
	case "upstream":
		t.upstreamHits++
	case "error":
		t.upstreamErrors++
	}
	t.ring[t.head] = ev
	t.head = (t.head + 1) % queryRingSize
	if t.count < queryRingSize {
		t.count++
	}
}

func (t *telemetry) clearRecent() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.head = 0
	t.count = 0
}

func (t *telemetry) snapshot() (MetricsSnapshot, []QueryEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()

	recent := make([]QueryEvent, 0, t.count)
	sumLatency := 0.0
	for i := 0; i < t.count; i++ {
		idx := (t.head - 1 - i + queryRingSize) % queryRingSize
		ev := t.ring[idx]
		recent = append(recent, ev)
		sumLatency += ev.LatencyMS
	}
	avg := 0.0
	if t.count > 0 {
		avg = round1(sumLatency / float64(t.count))
	}
	return MetricsSnapshot{
		TotalQueries:   t.totalQueries,
		LocalHits:      t.localHits,
		ForwardHits:    t.forwardHits,
		BlockedHits:    t.blockedHits,
		UpstreamHits:   t.upstreamHits,
		UpstreamErrors: t.upstreamErrors,
		AvgLatencyMS:   avg,
	}, recent
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
