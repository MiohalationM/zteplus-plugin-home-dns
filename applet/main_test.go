package applet

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func listenLoopbackUDPTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var lastErr error
	for i := 0; i < 16; i++ {
		udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		tcpLn, err := net.Listen("tcp", udpConn.LocalAddr().String())
		if err == nil {
			return udpConn, tcpLn
		}
		_ = udpConn.Close()
		lastErr = err
	}
	t.Fatalf("listen udp+tcp loopback pair: %v", lastErr)
	return nil, nil
}

func startMockDNS(t *testing.T, handler func(req []byte, viaTCP bool) []byte) (addr string, closeFn func()) {
	t.Helper()
	udpConn, tcpLn := listenLoopbackUDPTCP(t)
	var closed atomic.Bool
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if closed.Load() {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			if resp := handler(req, false); len(resp) > 0 {
				_, _ = udpConn.WriteTo(resp, peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				size := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, size)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				resp := handler(req, true)
				if len(resp) == 0 {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				_, _ = c.Write(lenBuf[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return udpConn.LocalAddr().String(), func() {
		closed.Store(true)
		_ = udpConn.Close()
		_ = tcpLn.Close()
	}
}

func makeStaticAReply(t *testing.T, req []byte, ip [4]byte) []byte {
	t.Helper()
	q, err := parseDNSQuery(req)
	if err != nil {
		t.Fatalf("parseDNSQuery in mock: %v", err)
	}
	return buildDNSResponse(q, rcodeNoError, true, []dnsAnswer{
		{Type: dnsTypeA, TTL: 60, RData: ip[:]},
	})
}

func queryUDP(t *testing.T, addr, domain string, qtype uint16, id uint16) ([]byte, dnsQuery) {
	t.Helper()
	req, err := buildDNSQuery(id, domain, qtype)
	if err != nil {
		t.Fatalf("buildDNSQuery: %v", err)
	}
	q, err := parseDNSQuery(req)
	if err != nil {
		t.Fatalf("parseDNSQuery: %v", err)
	}
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n], q
}

func queryTCP(t *testing.T, addr, domain string, qtype uint16, id uint16) ([]byte, dnsQuery) {
	t.Helper()
	req, err := buildDNSQuery(id, domain, qtype)
	if err != nil {
		t.Fatalf("buildDNSQuery: %v", err)
	}
	q, err := parseDNSQuery(req)
	if err != nil {
		t.Fatalf("parseDNSQuery: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(req)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatalf("write tcp len: %v", err)
	}
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write tcp req: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read tcp len: %v", err)
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	resp := make([]byte, size)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read tcp resp: %v", err)
	}
	return resp, q
}

func assertValidPluginAnswer(t *testing.T, resp []byte, q dnsQuery) {
	t.Helper()
	if len(resp) < 12+len(q.QuestionRaw) ||
		len(resp) > 65535 ||
		binary.BigEndian.Uint16(resp) != q.ID ||
		resp[2]&0x82 != 0x80 ||
		binary.BigEndian.Uint16(resp[4:]) != 1 ||
		!bytes.Equal(resp[12:12+len(q.QuestionRaw)], q.QuestionRaw) {
		t.Fatalf("response violated ZTEPlus dnsguard validPluginAnswer contract: len=%d id=%x flags=%02x%02x",
			len(resp), binary.BigEndian.Uint16(resp), resp[2], resp[3])
	}
	code := resp[3] & 0x0f
	if code != rcodeNoError && code != rcodeNXDomain {
		t.Fatalf("unexpected rcode %d", code)
	}
}

func newTestStack(t *testing.T, freeBytes uint64) (*configStore, *telemetry, *dnsServer, *httptest.Server, string) {
	t.Helper()
	dataDir := t.TempDir()
	now := time.Unix(1700000000, 0)
	store, err := newConfigStore(dataDir, storeOptions{
		lanIP:       "192.168.5.1",
		hostDNSPort: 1054,
		selfDNSPort: 1056,
		selfDNSAddr: "127.0.0.1:1056",
		freeSpaceFn: func(string) (uint64, error) { return freeBytes, nil },
		nowFn:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("newConfigStore: %v", err)
	}
	udpConn, tcpLn := listenLoopbackUDPTCP(t)
	tel := newTelemetry(func() time.Time { return now })
	dnsSrv := newDNSServer(store, tel, udpConn, tcpLn)
	dnsSrv.Start()
	httpSrv := httptest.NewServer(newHTTPHandler(store, tel, dnsSrv, udpConn.LocalAddr().String()))
	t.Cleanup(func() {
		httpSrv.Close()
		dnsSrv.Stop()
	})
	return store, tel, dnsSrv, httpSrv, udpConn.LocalAddr().String()
}

func TestLocalHostsWildcardAndNODATA(t *testing.T) {
	store, _, _, _, dnsAddr := newTestStack(t, flashFloorBytes+1<<20)

	if _, err := store.addHost(HostEntry{Domain: "*.nas.home", IPv4: "192.168.5.20", Enabled: true, Note: "NAS"}); err != nil {
		t.Fatalf("add wildcard host: %v", err)
	}
	if _, err := store.addHost(HostEntry{Domain: "dual.home", IPv4: "192.168.5.30", IPv6: "fd00::30", Enabled: true}); err != nil {
		t.Fatalf("add dual host: %v", err)
	}
	if _, err := store.addHost(HostEntry{Domain: "photo.nas.home", IPv4: "192.168.5.25", Enabled: true}); err != nil {
		t.Fatalf("add exact override host: %v", err)
	}

	// Default seeded router.home over UDP.
	resp, q := queryUDP(t, dnsAddr, "router.home", dnsTypeA, 0x1001)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ := parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "192.168.5.1" {
		t.Fatalf("router.home A got rcode=%d ips=%v", rcode, ips)
	}

	// Wildcard match over UDP and deep subdomain over TCP.
	resp, q = queryUDP(t, dnsAddr, "app.nas.home", dnsTypeA, 0x1002)
	assertValidPluginAnswer(t, resp, q)
	ips, _, _ = parseDNSAnswersIPs(resp)
	if len(ips) != 1 || ips[0] != "192.168.5.20" {
		t.Fatalf("app.nas.home got %v", ips)
	}
	resp, q = queryTCP(t, dnsAddr, "a.b.nas.home", dnsTypeA, 0x1003)
	assertValidPluginAnswer(t, resp, q)
	ips, _, _ = parseDNSAnswersIPs(resp)
	if len(ips) != 1 || ips[0] != "192.168.5.20" {
		t.Fatalf("a.b.nas.home TCP got %v", ips)
	}

	// Exact match overrides wildcard.
	resp, q = queryUDP(t, dnsAddr, "photo.nas.home", dnsTypeA, 0x1004)
	assertValidPluginAnswer(t, resp, q)
	ips, _, _ = parseDNSAnswersIPs(resp)
	if len(ips) != 1 || ips[0] != "192.168.5.25" {
		t.Fatalf("photo.nas.home override got %v", ips)
	}

	// AAAA on A-only host returns NOERROR NODATA (0 answers) so client doesn't stall.
	resp, q = queryUDP(t, dnsAddr, "router.home", dnsTypeAAAA, 0x1005)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ = parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 0 {
		t.Fatalf("router.home AAAA expected NODATA, got rcode=%d ips=%v", rcode, ips)
	}

	// Dual-stack host returns IPv6 for AAAA.
	resp, q = queryTCP(t, dnsAddr, "dual.home", dnsTypeAAAA, 0x1006)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ = parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "fd00::30" {
		t.Fatalf("dual.home AAAA got rcode=%d ips=%v", rcode, ips)
	}

	// Wildcard does NOT match bare base domain or sibling suffix.
	if dec := store.evaluate("nas.home"); dec.kind == matchLocal {
		t.Fatalf("wildcard *.nas.home must not match nas.home")
	}
	if dec := store.evaluate("other.home"); dec.kind == matchLocal {
		t.Fatalf("wildcard *.nas.home must not match other.home")
	}
}

func TestConditionalForwardFailoverAndTCPRetry(t *testing.T) {
	store, _, _, _, dnsAddr := newTestStack(t, flashFloorBytes+1<<20)

	var udpHits, tcpHits atomic.Int32
	mockFwdAddr, closeFwd := startMockDNS(t, func(req []byte, viaTCP bool) []byte {
		return makeStaticAReply(t, req, [4]byte{10, 10, 0, 42})
	})
	defer closeFwd()

	// Primary fails immediately (closed UDP port), secondary returns TC=1 on UDP and real answer on TCP.
	deadAddr, closeDead := startMockDNS(t, func(_ []byte, _ bool) []byte { return nil })
	closeDead()

	mockUpAddr, closeUp := startMockDNS(t, func(req []byte, viaTCP bool) []byte {
		if !viaTCP {
			udpHits.Add(1)
			q, _ := parseDNSQuery(req)
			return buildTruncatedResponse(q)
		}
		tcpHits.Add(1)
		return makeStaticAReply(t, req, [4]byte{203, 0, 113, 88})
	})
	defer closeUp()

	// Inject loopback mock addresses only in unit test.
	store.mu.Lock()
	store.allowLoopbackUpstreams = true
	store.mu.Unlock()

	if _, err := store.addForward(ForwardRule{Suffix: "corp.local", Upstream: mockFwdAddr, Enabled: true}); err != nil {
		t.Fatalf("addForward: %v", err)
	}
	if _, err := store.updateUpstreams([]string{deadAddr, mockUpAddr}); err != nil {
		t.Fatalf("updateUpstreams: %v", err)
	}

	// Conditional forwarder hit.
	resp, q := queryUDP(t, dnsAddr, "git.corp.local", dnsTypeA, 0x2001)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ := parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "10.10.0.42" {
		t.Fatalf("git.corp.local got rcode=%d ips=%v", rcode, ips)
	}

	// Fail over to the secondary, then let the client retry a truncated response.
	resp, q = queryUDP(t, dnsAddr, "example.org", dnsTypeA, 0x2002)
	if !bytes.Equal(resp, buildTruncatedResponse(q)) || udpHits.Load() != 1 || tcpHits.Load() != 0 {
		t.Fatalf("expected TC over UDP only, got %x (udp=%d tcp=%d)", resp, udpHits.Load(), tcpHits.Load())
	}
	resp, q = queryTCP(t, dnsAddr, "example.org", dnsTypeA, 0x2003)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ = parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "203.0.113.88" {
		t.Fatalf("example.org failover+TCP got rcode=%d ips=%v", rcode, ips)
	}
	if tcpHits.Load() != 1 || udpHits.Load() != 1 {
		t.Fatalf("TCP retry must use TCP directly (udp=%d tcp=%d)", udpHits.Load(), tcpHits.Load())
	}
}

func TestFamilyGuardAllowlistAndTemporaryPause(t *testing.T) {
	store, _, _, _, dnsAddr := newTestStack(t, flashFloorBytes+1<<20)

	mockUpAddr, closeUp := startMockDNS(t, func(req []byte, _ bool) []byte {
		return makeStaticAReply(t, req, [4]byte{198, 51, 100, 10})
	})
	defer closeUp()

	store.mu.Lock()
	store.allowLoopbackUpstreams = true
	store.mu.Unlock()
	if _, err := store.updateUpstreams([]string{mockUpAddr}); err != nil {
		t.Fatalf("updateUpstreams: %v", err)
	}

	// Enable guard in zero_ip mode with short_video preset + custom block + allowlist.
	_, err := store.updateGuard(GuardConfig{
		Enabled:      true,
		BlockMode:    blockModeZeroIP,
		Presets:      map[string]bool{"short_video": true},
		CustomBlocks: []string{"game.example.com"},
		Allowlist:    []string{"edu.douyin.com"},
	})
	if err != nil {
		t.Fatalf("updateGuard: %v", err)
	}

	// Preset block returns 0.0.0.0 for A and :: for AAAA.
	resp, q := queryUDP(t, dnsAddr, "www.douyin.com", dnsTypeA, 0x3001)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ := parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "0.0.0.0" {
		t.Fatalf("zero_ip block A got rcode=%d ips=%v", rcode, ips)
	}
	resp, q = queryUDP(t, dnsAddr, "sub.game.example.com", dnsTypeAAAA, 0x3002)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ = parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "::" {
		t.Fatalf("zero_ip block AAAA got rcode=%d ips=%v", rcode, ips)
	}

	// Allowlist overrides preset block.
	resp, q = queryUDP(t, dnsAddr, "edu.douyin.com", dnsTypeA, 0x3003)
	assertValidPluginAnswer(t, resp, q)
	ips, rcode, _ = parseDNSAnswersIPs(resp)
	if rcode != rcodeNoError || len(ips) != 1 || ips[0] != "198.51.100.10" {
		t.Fatalf("allowlist override got rcode=%d ips=%v", rcode, ips)
	}

	// Switch to nxdomain mode.
	_, err = store.updateGuard(GuardConfig{
		Enabled:   true,
		BlockMode: blockModeNXDomain,
		Presets:   map[string]bool{"short_video": true},
	})
	if err != nil {
		t.Fatalf("updateGuard nxdomain: %v", err)
	}
	resp, q = queryUDP(t, dnsAddr, "www.douyin.com", dnsTypeA, 0x3004)
	assertValidPluginAnswer(t, resp, q)
	if code := resp[3] & 0x0f; code != rcodeNXDomain {
		t.Fatalf("nxdomain mode expected rcode=3, got %d", code)
	}

	// Temporary 30-min pause lets traffic pass without touching flash config.
	paused, rem, err := store.setPauseMinutes(30)
	if err != nil || !paused || rem != 1800 {
		t.Fatalf("pause got paused=%v rem=%d err=%v", paused, rem, err)
	}
	resp, q = queryUDP(t, dnsAddr, "www.douyin.com", dnsTypeA, 0x3005)
	assertValidPluginAnswer(t, resp, q)
	ips, _, _ = parseDNSAnswersIPs(resp)
	if len(ips) != 1 || ips[0] != "198.51.100.10" {
		t.Fatalf("paused guard should resolve upstream, got %v", ips)
	}

	// Resume immediately.
	paused, rem, err = store.setPauseMinutes(0)
	if err != nil || paused || rem != 0 {
		t.Fatalf("resume got paused=%v rem=%d err=%v", paused, rem, err)
	}
	resp, q = queryUDP(t, dnsAddr, "www.douyin.com", dnsTypeA, 0x3006)
	assertValidPluginAnswer(t, resp, q)
	if code := resp[3] & 0x0f; code != rcodeNXDomain {
		t.Fatalf("resumed guard should block again, got rcode=%d", code)
	}
}

func TestLoopPreventionAndFlashFloor507(t *testing.T) {
	// 1. Loop upstream rejection via HTTP API.
	_, _, _, httpSrv, _ := newTestStack(t, flashFloorBytes+1<<20)
	for _, bad := range []string{"127.0.0.1:1054", "127.0.0.1:1056", "127.0.0.1:53", "[::1]:53", "0.0.0.0:53", "192.168.5.1:53", "192.168.5.1:1054", "[::ffff:127.0.0.1]:53"} {
		body, _ := json.Marshal(map[string]any{"upstreams": []string{bad}})
		req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/upstreams", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("put upstream %s: %v", bad, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting loop upstream %s, got %d", bad, resp.StatusCode)
		}
	}

	// 2. Flash floor returns HTTP 507.
	_, _, _, lowSrv, _ := newTestStack(t, flashFloorBytes+1024)
	body := []byte(`{"domain":"nas.home","ipv4":"192.168.5.10","enabled":true}`)
	resp, err := http.Post(lowSrv.URL+"/api/hosts", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post host low storage: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 on low storage, got %d", resp.StatusCode)
	}
}

func TestHTTPAPICRUDTestAndStatusCLI(t *testing.T) {
	store, _, _, httpSrv, _ := newTestStack(t, flashFloorBytes+1<<20)

	// Create host.
	resp, err := http.Post(httpSrv.URL+"/api/hosts", "application/json", strings.NewReader(`{"domain":"nas.home","ipv4":"192.168.5.10","note":"NAS"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/hosts failed: err=%v status=%v", err, resp)
	}
	var created HostEntry
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()

	// Verify config file persisted with 0600 permissions.
	info, err := os.Stat(filepath.Join(store.dataDir, configFileName))
	if err != nil {
		t.Fatalf("config.json missing: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("config.json mode expected 0600, got %o", mode)
	}

	// Update host.
	req, _ := http.NewRequest(http.MethodPut, httpSrv.URL+"/api/hosts/"+created.ID, strings.NewReader(`{"domain":"nas.home","ipv4":"192.168.5.11","enabled":true,"note":"NAS 新地址"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/hosts failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Test endpoint.
	resp, err = http.Post(httpSrv.URL+"/api/test", "application/json", strings.NewReader(`{"domain":"nas.home","qtype":"A"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/test failed: err=%v", err)
	}
	var testRes dnsTestResult
	_ = json.NewDecoder(resp.Body).Decode(&testRes)
	_ = resp.Body.Close()
	if testRes.Action != "local" || len(testRes.Answers) != 1 || testRes.Answers[0] != "192.168.5.11" {
		t.Fatalf("unexpected /api/test result: %+v", testRes)
	}

	// Add and delete forward rule.
	resp, err = http.Post(httpSrv.URL+"/api/forwards", "application/json", strings.NewReader(`{"suffix":"ts.net","upstream":"100.100.100.100:53","note":"组网"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/forwards failed: err=%v status=%v", err, resp)
	}
	var fwd ForwardRule
	_ = json.NewDecoder(resp.Body).Decode(&fwd)
	_ = resp.Body.Close()

	req, _ = http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/forwards/"+fwd.ID, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/forwards failed: err=%v", err)
	}
	_ = resp.Body.Close()

	// Delete host.
	req, _ = http.NewRequest(http.MethodDelete, httpSrv.URL+"/api/hosts/"+created.ID, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/hosts failed: err=%v", err)
	}
	_ = resp.Body.Close()

	// Clear queries endpoint.
	resp, err = http.Post(httpSrv.URL+"/api/queries/clear", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/queries/clear failed: err=%v", err)
	}
	_ = resp.Body.Close()

	// Verify --status printer.
	addr := strings.TrimPrefix(httpSrv.URL, "http://")
	var out bytes.Buffer
	if err := printStatus(addr, &out); err != nil {
		t.Fatalf("printStatus: %v", err)
	}
	if !strings.Contains(out.String(), "内网域名 DNS 运行中") {
		t.Fatalf("unexpected status output: %q", out.String())
	}
}

func TestEmbeddedWebCSPAndSDKPaths(t *testing.T) {
	_, _, _, httpSrv, _ := newTestStack(t, flashFloorBytes+1<<20)

	for _, path := range []string{"/", "/style.css", "/app.js"} {
		resp, err := http.Get(httpSrv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status %d", path, resp.StatusCode)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing nosniff header on %s", path)
		}
		body := string(raw)
		if strings.Contains(body, "https://") || strings.Contains(body, "http://") {
			t.Fatalf("external URL found in %s", path)
		}
		if path == "/" {
			if !strings.Contains(body, "/api/v1/rpkg-sdk/theme.css") || !strings.Contains(body, "/api/v1/rpkg-sdk/bridge.js") {
				t.Fatalf("index.html missing rpkg-sdk links")
			}
			lower := strings.ToLower(body)
			if strings.Contains(lower, "style=") || strings.Contains(lower, "onclick=") || strings.Contains(lower, "onchange=") || strings.Contains(lower, "onsubmit=") {
				t.Fatalf("inline style/handler found in index.html")
			}
			if strings.Count(lower, "<script ") != 2 || strings.Contains(lower, "<script>") {
				t.Fatalf("unexpected script tags in index.html")
			}
		}
		if path == "/app.js" {
			if strings.Contains(body, "innerHTML") || strings.Contains(body, "outerHTML") {
				t.Fatalf("innerHTML/outerHTML forbidden in app.js")
			}
			if strings.Contains(body, "api('/api/") || strings.Contains(body, "api(\"/api/") || strings.Contains(body, "apiRequest('/api/") {
				t.Fatalf("leading slash in plugin API path breaks rpkg proxy")
			}
			if !strings.Contains(body, "sdk.syncHeight") {
				t.Fatalf("app.js must call sdk.syncHeight()")
			}
		}
	}
}

func TestLocalhostOffline(t *testing.T) {
	store, _, srv, _, _ := newTestStack(t, flashFloorBytes+1<<20)
	store.mu.Lock()
	store.cfg.Hosts = nil
	store.cfg.Upstreams = nil
	store.mu.Unlock()
	for qt, want := range map[uint16]string{dnsTypeA: "127.0.0.1", dnsTypeAAAA: "::1", 16: ""} {
		req, err := buildDNSQuery(123, "localhost.", qt)
		if err != nil {
			t.Fatal(err)
		}
		copy(req[13:], "LoCaLHosT")
		q, err := parseDNSQuery(req)
		if err != nil {
			t.Fatal(err)
		}
		for _, tcp := range []bool{false, true} {
			resp := srv.handleQuery(t.Context(), req, tcp)
			assertValidPluginAnswer(t, resp, q)
			ips, rc, err := parseDNSAnswersIPs(resp)
			if err != nil || rc != rcodeNoError || strings.Join(ips, ",") != want || int(binary.BigEndian.Uint16(resp[6:])) != len(ips) {
				t.Fatalf("localhost %s tcp=%v rcode=%v ips=%v err=%v", qtypeName(qt), tcp, rc, ips, err)
			}
		}
	}
}

func TestOversizedUDPResponse(t *testing.T) {
	store, _, _, _, dnsAddr := newTestStack(t, flashFloorBytes+1<<20)
	addr, closeMock := startMockDNS(t, func(req []byte, tcp bool) []byte {
		q, _ := parseDNSQuery(req)
		size := 600
		if q.Domain == "large.test" {
			size = maxEDNSUDPSize + 100
		}
		return buildDNSResponse(q, rcodeNoError, false, []dnsAnswer{{Type: 16, RData: make([]byte, size)}})
	})
	defer closeMock()
	store.mu.Lock()
	store.cfg.Upstreams = []string{addr}
	store.mu.Unlock()
	for _, domain := range []string{"small.test", "large.test"} {
		resp, q := queryUDP(t, dnsAddr, domain, 16, 321)
		if !bytes.Equal(resp, buildTruncatedResponse(q)) {
			t.Fatalf("expected TC for %s", domain)
		}
	}
}

func TestSerializedConfigFlashFloor(t *testing.T) {
	store, _, _, _, _ := newTestStack(t, flashFloorBytes+1<<20)
	cfg := defaultConfig("192.168.5.1")
	for _, size := range []int{1, 64 << 10} {
		cfg.Hosts[0].Note = strings.Repeat("x", size)
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		free := flashFloorBytes + max(uint64(64<<10), uint64(len(raw)+1+16*1024)) - 1
		store.freeSpaceFn = func(string) (uint64, error) { return free, nil }
		if err := store.persistLocked(cfg); !errors.Is(err, errLowStorage) {
			t.Fatalf("below floor: %v", err)
		}
		free++
		if err := store.persistLocked(cfg); err != nil {
			t.Fatalf("at floor: %v", err)
		}
	}
}

func TestParseHostUpstreamDNSLoopGuards(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"127.0.0.1:41234", "127.0.0.1:41234"},
		{"[::1]:41234", "[::1]:41234"},
		{"127.0.0.1:1056", ""}, // self DNS port must be rejected
		{"127.0.0.1:1054", ""}, // host capture DNS port must be rejected
		{"127.0.0.1:0", ""},
		{"192.168.5.1:5353", ""}, // non-loopback rejected
		{"223.5.5.5:53", ""},     // public IP rejected
		{"not-an-addr", ""},
	}
	for _, tc := range cases {
		if got := parseHostUpstreamDNS(tc.raw, 1056, 1054); got != tc.want {
			t.Fatalf("parseHostUpstreamDNS(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestHostUpstreamDNSBridgePriorityAndAPI(t *testing.T) {
	var hostHits, fallbackHits atomic.Int32
	hostAddr, stopHost := startMockDNS(t, func(req []byte, _ bool) []byte {
		hostHits.Add(1)
		return makeStaticAReply(t, req, [4]byte{203, 0, 113, 10})
	})
	defer stopHost()

	fallbackAddr, stopFallback := startMockDNS(t, func(req []byte, _ bool) []byte {
		fallbackHits.Add(1)
		return makeStaticAReply(t, req, [4]byte{203, 0, 113, 20})
	})
	defer stopFallback()

	store, err := newConfigStore(t.TempDir(), storeOptions{
		lanIP:           "192.168.5.1",
		hostDNSPort:     1054,
		hostUpstreamDNS: hostAddr,
		selfDNSPort:     1056,
		selfDNSAddr:     "127.0.0.1:1056",
		freeSpaceFn:     func(string) (uint64, error) { return flashFloorBytes + 1<<20, nil },
	})
	if err != nil {
		t.Fatalf("newConfigStore: %v", err)
	}
	// User-entered loopback upstreams must still be rejected even when host bridge is active.
	if _, err := store.updateUpstreams([]string{"127.0.0.1:5353"}); err == nil {
		t.Fatal("expected manual loopback upstream to be rejected")
	}
	// Allow local mock fallback only inside store test config.
	store.allowLoopbackUpstreams = true
	if _, err := store.updateUpstreams([]string{fallbackAddr}); err != nil {
		t.Fatalf("updateUpstreams fallback: %v", err)
	}
	store.allowLoopbackUpstreams = false

	dec := store.evaluate("example.org")
	if dec.kind != matchUpstream || len(dec.upstreams) != 2 || dec.upstreams[0] != hostAddr || dec.upstreams[1] != fallbackAddr {
		t.Fatalf("unexpected upstreams order: %+v", dec.upstreams)
	}

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp", udpConn.LocalAddr().String())
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}
	tel := newTelemetry(nil)
	dnsSrv := newDNSServer(store, tel, udpConn, tcpLn)
	dnsSrv.Start()
	defer dnsSrv.Stop()

	res, err := dnsSrv.testQuery(t.Context(), "example.org", "A")
	if err != nil {
		t.Fatalf("testQuery: %v", err)
	}
	if len(res.Answers) != 1 || res.Answers[0] != "203.0.113.10" {
		t.Fatalf("answers = %v, want [203.0.113.10] via host bridge", res.Answers)
	}
	if hostHits.Load() != 1 || fallbackHits.Load() != 0 {
		t.Fatalf("hits host=%d fallback=%d, want 1/0", hostHits.Load(), fallbackHits.Load())
	}

	h := newHTTPHandler(store, tel, dnsSrv, udpConn.LocalAddr().String())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status -> %d", rec.Code)
	}
	var st statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.HostUpstreamDNS != hostAddr {
		t.Fatalf("status.HostUpstreamDNS = %q, want %q", st.HostUpstreamDNS, hostAddr)
	}

	recCfg := httptest.NewRecorder()
	h.ServeHTTP(recCfg, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	var cfgRes configResponse
	if err := json.Unmarshal(recCfg.Body.Bytes(), &cfgRes); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if cfgRes.HostUpstreamDNS != hostAddr {
		t.Fatalf("config.HostUpstreamDNS = %q, want %q", cfgRes.HostUpstreamDNS, hostAddr)
	}
}
