package applet

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/*
var embeddedWebFS embed.FS

const maxJSONBody = 64 * 1024

type apiServer struct {
	store     *configStore
	telemetry *telemetry
	dns       *dnsServer
	dnsListen string
	startedAt time.Time
	webFS     fs.FS
	summary   *summaryReporter
}

type statusGuardSummary struct {
	Enabled         bool     `json:"enabled"`
	BlockMode       string   `json:"block_mode"`
	Paused          bool     `json:"paused"`
	PauseRemainingS int64    `json:"pause_remaining_s"`
	ActivePresets   []string `json:"active_presets"`
}

type statusResponse struct {
	Running          bool               `json:"running"`
	DNSListen        string             `json:"dns_listen"`
	LANIP            string             `json:"lan_ip"`
	HostDNSPort      int                `json:"host_dns_port"`
	HostUpstreamDNS  string             `json:"host_upstream_dns,omitempty"`
	UptimeS          int64              `json:"uptime_s"`
	HostCount        int                `json:"host_count"`
	EnabledHostCount int                `json:"enabled_host_count"`
	ForwardCount     int                `json:"forward_count"`
	Upstreams        []string           `json:"upstreams"`
	Guard            statusGuardSummary `json:"guard"`
	Metrics          MetricsSnapshot    `json:"metrics"`
	RecentQueries    []QueryEvent       `json:"recent_queries"`
}

type configResponse struct {
	Config          Config       `json:"config"`
	Presets         []presetMeta `json:"presets"`
	LANIP           string       `json:"lan_ip"`
	HostDNSPort     int          `json:"host_dns_port"`
	HostUpstreamDNS string       `json:"host_upstream_dns,omitempty"`
	DNSListen       string       `json:"dns_listen"`
	GuardPaused     bool         `json:"guard_paused"`
	PauseRemainingS int64        `json:"pause_remaining_s"`
}

func newHTTPHandler(store *configStore, tel *telemetry, dns *dnsServer, dnsListen string) http.Handler {
	return newHTTPHandlerWithSummary(store, tel, dns, dnsListen, nil)
}

func newHTTPHandlerWithSummary(store *configStore, tel *telemetry, dns *dnsServer, dnsListen string, summary *summaryReporter) http.Handler {
	sub, err := fs.Sub(embeddedWebFS, "web")
	if err != nil {
		panic(err)
	}
	s := &apiServer{
		store:     store,
		telemetry: tel,
		dns:       dns,
		dnsListen: dnsListen,
		startedAt: time.Now(),
		webFS:     sub,
		summary:   summary,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("POST /api/hosts", s.handleAddHost)
	mux.HandleFunc("PUT /api/hosts/{id}", s.handleUpdateHost)
	mux.HandleFunc("DELETE /api/hosts/{id}", s.handleDeleteHost)
	mux.HandleFunc("POST /api/forwards", s.handleAddForward)
	mux.HandleFunc("DELETE /api/forwards/{id}", s.handleDeleteForward)
	mux.HandleFunc("PUT /api/guard", s.handleUpdateGuard)
	mux.HandleFunc("POST /api/guard/pause", s.handlePauseGuard)
	mux.HandleFunc("PUT /api/upstreams", s.handleUpdateUpstreams)
	mux.HandleFunc("POST /api/test", s.handleTest)
	mux.HandleFunc("POST /api/queries/clear", s.handleClearQueries)
	mux.HandleFunc("GET /", s.handleStatic)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errLowStorage):
		writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": err.Error()})
	case errors.Is(err, errNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, errConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("请求内容格式不正确")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("请求体包含多余内容")
	}
	return nil
}

func (s *apiServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	cfg, paused, rem := s.store.snapshot()
	metrics, recent := s.telemetry.snapshot()
	enabledHosts := 0
	for _, h := range cfg.Hosts {
		if h.Enabled {
			enabledHosts++
		}
	}
	activePresets := make([]string, 0, len(guardPresets))
	for _, p := range guardPresets {
		if cfg.Guard.Presets[p.ID] {
			activePresets = append(activePresets, p.Label)
		}
	}
	writeJSON(w, http.StatusOK, statusResponse{
		Running:          true,
		DNSListen:        s.dnsListen,
		LANIP:            s.store.lanIPStr,
		HostDNSPort:      s.store.hostDNSPort,
		HostUpstreamDNS:  s.store.hostUpstreamDNS,
		UptimeS:          int64(time.Since(s.startedAt).Seconds()),
		HostCount:        len(cfg.Hosts),
		EnabledHostCount: enabledHosts,
		ForwardCount:     len(cfg.Forwards),
		Upstreams:        cfg.Upstreams,
		Guard: statusGuardSummary{
			Enabled:         cfg.Guard.Enabled,
			BlockMode:       cfg.Guard.BlockMode,
			Paused:          paused,
			PauseRemainingS: rem,
			ActivePresets:   activePresets,
		},
		Metrics:       metrics,
		RecentQueries: recent,
	})
}

func (s *apiServer) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, paused, rem := s.store.snapshot()
	writeJSON(w, http.StatusOK, configResponse{
		Config:          cfg,
		Presets:         presetMetaList(),
		LANIP:           s.store.lanIPStr,
		HostDNSPort:     s.store.hostDNSPort,
		HostUpstreamDNS: s.store.hostUpstreamDNS,
		DNSListen:       s.dnsListen,
		GuardPaused:     paused,
		PauseRemainingS: rem,
	})
}

type hostPayload struct {
	Domain  string `json:"domain"`
	IPv4    string `json:"ipv4"`
	IPv6    string `json:"ipv6"`
	TTL     uint32 `json:"ttl"`
	Enabled *bool  `json:"enabled"`
	Note    string `json:"note"`
}

func (p hostPayload) toEntry() HostEntry {
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	return HostEntry{
		Domain:  p.Domain,
		IPv4:    p.IPv4,
		IPv6:    p.IPv6,
		TTL:     p.TTL,
		Enabled: enabled,
		Note:    p.Note,
	}
}

func (s *apiServer) handleAddHost(w http.ResponseWriter, r *http.Request) {
	var p hostPayload
	if err := decodeJSON(w, r, &p); err != nil {
		writeErr(w, err)
		return
	}
	entry, err := s.store.addHost(p.toEntry())
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusCreated, entry)
}

func (s *apiServer) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var p hostPayload
	if err := decodeJSON(w, r, &p); err != nil {
		writeErr(w, err)
		return
	}
	entry, err := s.store.updateHost(id, p.toEntry())
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, entry)
}

func (s *apiServer) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.deleteHost(id); err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type forwardPayload struct {
	Suffix   string `json:"suffix"`
	Upstream string `json:"upstream"`
	Enabled  *bool  `json:"enabled"`
	Note     string `json:"note"`
}

func (s *apiServer) handleAddForward(w http.ResponseWriter, r *http.Request) {
	var p forwardPayload
	if err := decodeJSON(w, r, &p); err != nil {
		writeErr(w, err)
		return
	}
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	rule, err := s.store.addForward(ForwardRule{
		Suffix:   p.Suffix,
		Upstream: p.Upstream,
		Enabled:  enabled,
		Note:     p.Note,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusCreated, rule)
}

func (s *apiServer) handleDeleteForward(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.deleteForward(id); err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *apiServer) handleUpdateGuard(w http.ResponseWriter, r *http.Request) {
	var g GuardConfig
	if err := decodeJSON(w, r, &g); err != nil {
		writeErr(w, err)
		return
	}
	saved, err := s.store.updateGuard(g)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	_, paused, rem := s.store.snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"guard":             saved,
		"guard_paused":      paused,
		"pause_remaining_s": rem,
	})
}

func (s *apiServer) handlePauseGuard(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	paused, rem, err := s.store.setPauseMinutes(body.Minutes)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]any{
		"paused":            paused,
		"pause_remaining_s": rem,
	})
}

func (s *apiServer) handleUpdateUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Upstreams []string `json:"upstreams"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	clean, err := s.store.updateUpstreams(body.Upstreams)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": clean})
}

func (s *apiServer) handleTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
		QType  string `json:"qtype"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.dns.testQuery(r.Context(), body.Domain, body.QType)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *apiServer) handleClearQueries(w http.ResponseWriter, _ *http.Request) {
	s.telemetry.clearRecent()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *apiServer) handleStatic(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/")
	if rel == "" {
		rel = "index.html"
	}
	if strings.Contains(rel, "..") || strings.ContainsRune(rel, 0) {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(s.webFS, rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ext := strings.ToLower(filepath.Ext(rel))
	ct := mime.TypeByExtension(ext)
	if ct == "" {
		switch ext {
		case ".html":
			ct = "text/html; charset=utf-8"
		case ".css":
			ct = "text/css; charset=utf-8"
		case ".js":
			ct = "application/javascript; charset=utf-8"
		default:
			ct = "application/octet-stream"
		}
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=60")
	_, _ = w.Write(data)
}
