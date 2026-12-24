package main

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

func main() {
	httpAddr := flag.String("http", "127.0.0.1:9118", "HTTP 控制台监听地址")
	dnsAddr := flag.String("dns", "127.0.0.1:1056", "DNS 服务监听地址（UDP/TCP）")
	dataDir := flag.String("data-dir", ".", "持久化配置目录")
	lanIP := flag.String("lan-ip", "192.168.5.1", "路由器局域网 IP")
	hostDNSPort := flag.Int("host-dns-port", 1054, "宿主 DNS 端口（用于循环防护校验）")
	hostUpstreamDNS := flag.String("host-upstream-dns", os.Getenv("RPKG_UPSTREAM_DNS"), "宿主注入的无环路回环上游 DNS（如 127.0.0.1:xxxxx）")
	statusOnly := flag.Bool("status", false, "输出运行状态摘要并退出")
	flag.Parse()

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
	dnsSrv := newDNSServer(store, tel, udpConn, tcpLn)
	dnsSrv.Start()

	httpSrv := &http.Server{
		Handler:           newHTTPHandler(store, tel, dnsSrv, *dnsAddr),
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

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("home-dns: received %s, shutting down", sig)
	case err := <-errCh:
		log.Printf("home-dns: http error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	dnsSrv.Stop()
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
