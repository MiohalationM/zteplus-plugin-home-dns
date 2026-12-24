package applet

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envPort(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return strconv.Itoa(p)
}

func envPortInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return p
}

func buildSummary(store *configStore, tel *telemetry) summaryPayload {
	cfg, paused, _ := store.snapshot()
	metricsSnap, _ := tel.snapshot()
	enabledHosts := 0
	for _, h := range cfg.Hosts {
		if h.Enabled {
			enabledHosts++
		}
	}
	activeRules := 0
	for _, f := range cfg.Forwards {
		if f.Enabled {
			activeRules++
		}
	}
	if cfg.Guard.Enabled && !paused {
		activeRules += len(cfg.Guard.CustomBlocks)
		for _, p := range guardPresets {
			if cfg.Guard.Presets[p.ID] {
				activeRules++
			}
		}
	}
	upstreamMode := "custom"
	upstreamLabel := "自定义上游"
	if store.hostUpstreamDNS != "" {
		upstreamMode = "host_bridge"
		upstreamLabel = "宿主加密桥"
	}
	return summaryPayload{
		Text: fmt.Sprintf("本地域名 %d · 规则 %d · 查询 %d · 上游: %s",
			enabledHosts, activeRules, metricsSnap.TotalQueries, upstreamLabel),
		Metrics: map[string]string{
			"hosts":      strconv.Itoa(enabledHosts),
			"rules":      strconv.Itoa(activeRules),
			"queries":    strconv.FormatUint(metricsSnap.TotalQueries, 10),
			"local_hits": strconv.FormatUint(metricsSnap.LocalHits, 10),
			"blocked":    strconv.FormatUint(metricsSnap.BlockedHits, 10),
			"upstream":   upstreamMode,
		},
	}
}

func Main() {
	defaultHTTP := net.JoinHostPort("127.0.0.1", envPort("RPKG_ADMIN_PORT", "9118"))
	defaultDNS := net.JoinHostPort("127.0.0.1", envPort("RPKG_PLUGIN_DNS_PORT", "1056"))
	fsFlags := flag.NewFlagSet("home-dns", flag.ContinueOnError)
	httpAddr := fsFlags.String("http", defaultHTTP, "HTTP 控制台监听地址")
	dnsAddr := fsFlags.String("dns", defaultDNS, "DNS 服务监听地址（UDP/TCP）")
	dataDir := fsFlags.String("data-dir", envOr("RPKG_DATA_DIR", "."), "持久化配置目录")
	lanIP := fsFlags.String("lan-ip", envOr("RPKG_LAN_IP", "192.168.5.1"), "路由器局域网 IP")
	hostDNSPort := fsFlags.Int("host-dns-port", envPortInt("RPKG_DNS_PORT", 1054), "宿主 DNS 端口（用于循环防护校验）")
	hostUpstreamDNS := fsFlags.String("host-upstream-dns", os.Getenv("RPKG_UPSTREAM_DNS"), "宿主注入的无环路回环上游 DNS（如 127.0.0.1:xxxxx）")
	statusOnly := fsFlags.Bool("status", false, "输出运行状态摘要并退出")
	if err := fsFlags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *statusOnly {
		if err := printStatus(*httpAddr, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "home-dns: %v\n", err)
			os.Exit(1)
		}
		return
	}

	selfPort := 1056
	if _, p, err := net.SplitHostPort(*dnsAddr); err == nil {
		if pn, err := strconv.Atoi(p); err == nil && pn > 0 && pn <= 65535 {
			selfPort = pn
		}
	}

	store, err := newConfigStore(*dataDir, storeOptions{
		lanIP:           *lanIP,
		hostDNSPort:     *hostDNSPort,
		hostUpstreamDNS: *hostUpstreamDNS,
		selfDNSPort:     selfPort,
		selfDNSAddr:     *dnsAddr,
	})
	if err != nil {
		log.Fatalf("home-dns: init config: %v", err)
	}

	udpConn, err := net.ListenPacket("udp", *dnsAddr)
	if err != nil {
		log.Fatalf("home-dns: listen udp %s: %v", *dnsAddr, err)
	}
	tcpLn, err := net.Listen("tcp", *dnsAddr)
	if err != nil {
		_ = udpConn.Close()
		log.Fatalf("home-dns: listen tcp %s: %v", *dnsAddr, err)
	}
	httpLn, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		log.Fatalf("home-dns: listen http %s: %v", *httpAddr, err)
	}

	tel := newTelemetry(nil)
	summary := newSummaryReporterFromEnv(func() summaryPayload {
		return buildSummary(store, tel)
	})
	dnsSrv := newDNSServer(store, tel, udpConn, tcpLn)
	dnsSrv.Start()

	httpHandler := newHTTPHandlerWithSummary(store, tel, dnsSrv, *dnsAddr, summary)
	httpSrv := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if store.hostUpstreamDNS != "" {
		log.Printf("home-dns: listening dns=%s http=%s lan_ip=%s host_upstream_dns=%s", *dnsAddr, *httpAddr, store.lanIPStr, store.hostUpstreamDNS)
	} else {
		log.Printf("home-dns: listening dns=%s http=%s lan_ip=%s", *dnsAddr, *httpAddr, store.lanIPStr)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	summary.start(ctx)

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		log.Printf("home-dns: shutting down")
	case err := <-errCh:
		log.Printf("home-dns: http error: %v", err)
		stop()
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	dnsSrv.Stop()
	summary.stop()
}

func printStatus(httpAddr string, out io.Writer) error {
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	url := "http://" + strings.TrimSpace(httpAddr) + "/api/status"
	resp, err := client.Get(url)
	if err != nil {
		return errors.New("服务尚未就绪或未运行")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("查询状态返回异常状态码 %d", resp.StatusCode)
	}
	var st statusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&st); err != nil {
		return errors.New("解析状态响应失败")
	}
	fmt.Fprintf(out, "内网域名 DNS 运行中 | 监听 %s | 本地域名 %d 条 · 条件转发 %d 条 | 累计解析 %d 次（本地命中 %d / 已拦截 %d）\n",
		st.DNSListen, st.HostCount, st.ForwardCount,
		st.Metrics.TotalQueries, st.Metrics.LocalHits, st.Metrics.BlockedHits)
	if st.HostUpstreamDNS != "" {
		fmt.Fprintf(out, "宿主加密上游：%s（自动复用 ZTEPlus 优选上游与缓存，不可用时回退备用上游）\n", st.HostUpstreamDNS)
	}
	switch {
	case st.Guard.Enabled && st.Guard.Paused:
		mins := (st.Guard.PauseRemainingS + 59) / 60
		fmt.Fprintf(out, "家庭守护：已开启（临时暂停剩余约 %d 分钟）\n", mins)
	case st.Guard.Enabled:
		if len(st.Guard.ActivePresets) > 0 {
			fmt.Fprintf(out, "家庭守护：守护中（已启用：%s）\n", strings.Join(st.Guard.ActivePresets, "、"))
		} else {
			fmt.Fprintln(out, "家庭守护：守护中")
		}
	default:
		fmt.Fprintln(out, "家庭守护：未开启")
	}
	return nil
}
