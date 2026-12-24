package applet

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSummaryReporterHomeDNS(t *testing.T) {
	t.Setenv("RPKG_HOST_API", "")
	t.Setenv("RPKG_HOST_TOKEN", "")
	if r := newSummaryReporterFromEnv(func() summaryPayload { return summaryPayload{Text: "ok"} }); r != nil {
		t.Fatal("expected nil reporter when env unset")
	}

	var hits atomic.Int32
	var gotAuth, gotPath string
	var got summaryPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := newConfigStore(t.TempDir(), storeOptions{
		lanIP:           "192.168.5.1",
		hostDNSPort:     1054,
		hostUpstreamDNS: "127.0.0.1:21054",
		selfDNSPort:     1056,
		selfDNSAddr:     "127.0.0.1:1056",
	})
	if err != nil {
		t.Fatalf("newConfigStore: %v", err)
	}
	tel := newTelemetry(nil)
	tel.record("router.home", "A", "local", "192.168.5.1", 0.2)

	r := newSummaryReporter(srv.URL, "dns-tok", func() summaryPayload { return buildSummary(store, tel) })
	if r == nil {
		t.Fatal("expected reporter")
	}
	data, err := marshalSummary(buildSummary(store, tel))
	if err != nil {
		t.Fatalf("marshalSummary: %v", err)
	}
	if !r.post(context.Background(), data) {
		t.Fatal("expected post to succeed")
	}
	if hits.Load() != 1 || gotPath != "/v1/summary" || gotAuth != "Bearer dns-tok" {
		t.Fatalf("unexpected request: hits=%d path=%q auth=%q", hits.Load(), gotPath, gotAuth)
	}
	if got.Metrics["hosts"] != "1" || got.Metrics["queries"] != "1" || got.Metrics["upstream"] != "host_bridge" {
		t.Fatalf("unexpected metrics: %+v", got)
	}
}
