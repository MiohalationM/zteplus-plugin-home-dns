package applet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dnsClassIN uint16 = 1

	dnsTypeA     uint16 = 1
	dnsTypeAAAA  uint16 = 28
	dnsTypeOPT   uint16 = 41
	dnsTypeSVCB  uint16 = 64
	dnsTypeHTTPS uint16 = 65
	dnsTypeANY   uint16 = 255

	rcodeNoError  byte = 0
	rcodeFormErr  byte = 1
	rcodeServFail byte = 2
	rcodeNXDomain byte = 3
	rcodeNotImp   byte = 4

	defaultUDPSize     = 512
	defaultEDNSUDPSize = 1232
	maxEDNSUDPSize     = 4096
	upstreamBudget     = 1200 * time.Millisecond
	maxTCPMsgSize      = 65535
	maxUDPWorkers      = 64
	maxTCPConns        = 32
	tcpIdleTimeout     = 3 * time.Second
)

type dnsQuery struct {
	ID          uint16
	Opcode      byte
	RD          bool
	Domain      string
	QType       uint16
	QClass      uint16
	QuestionRaw []byte
	HasEDNS     bool
	MaxUDPSize  int
}

type dnsAnswer struct {
	Type  uint16
	TTL   uint32
	RData []byte
}

func qtypeName(t uint16) string {
	switch t {
	case dnsTypeA:
		return "A"
	case dnsTypeAAAA:
		return "AAAA"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 33:
		return "SRV"
	case dnsTypeSVCB:
		return "SVCB"
	case dnsTypeHTTPS:
		return "HTTPS"
	case dnsTypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func parseQType(s string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "A":
		return dnsTypeA, nil
	case "AAAA":
		return dnsTypeAAAA, nil
	case "CNAME":
		return 5, nil
	case "MX":
		return 15, nil
	case "TXT":
		return 16, nil
	case "HTTPS":
		return dnsTypeHTTPS, nil
	case "SVCB":
		return dnsTypeSVCB, nil
	default:
		return 0, fmt.Errorf("不支持的查询类型：%s", s)
	}
}

func parseDNSName(msg []byte, offset int) (name string, endOffset int, err error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errors.New("dns name offset out of range")
	}
	var b strings.Builder
	cur := offset
	jumped := false
	jumps := 0
	for {
		if cur >= len(msg) {
			return "", 0, errors.New("truncated dns name")
		}
		length := int(msg[cur])
		if length == 0 {
			if !jumped {
				endOffset = cur + 1
			}
			return strings.ToLower(b.String()), endOffset, nil
		}
		switch length & 0xc0 {
		case 0xc0:
			if cur+1 >= len(msg) {
				return "", 0, errors.New("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if ptr >= len(msg) {
				return "", 0, errors.New("compression pointer out of range")
			}
			if !jumped {
				endOffset = cur + 2
				jumped = true
			}
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("dns compression pointer loop")
			}
			cur = ptr
		case 0x00:
			if length > 63 || cur+1+length > len(msg) {
				return "", 0, errors.New("invalid dns label length")
			}
			if b.Len() > 0 {
				if b.Len()+1+length > 253 {
					return "", 0, errors.New("dns name too long")
				}
				b.WriteByte('.')
			} else if length > 253 {
				return "", 0, errors.New("dns name too long")
			}
			b.Write(msg[cur+1 : cur+1+length])
			cur += 1 + length
		default:
			return "", 0, errors.New("invalid dns label flags")
		}
	}
}

func skipDNSRR(msg []byte, offset int) (rrType uint16, rrClass uint16, next int, err error) {
	_, end, err := parseDNSName(msg, offset)
	if err != nil {
		return 0, 0, 0, err
	}
	if end+10 > len(msg) {
		return 0, 0, 0, errors.New("truncated dns resource record")
	}
	rrType = binary.BigEndian.Uint16(msg[end : end+2])
	rrClass = binary.BigEndian.Uint16(msg[end+2 : end+4])
	rdLen := int(binary.BigEndian.Uint16(msg[end+8 : end+10]))
	next = end + 10 + rdLen
	if next > len(msg) {
		return 0, 0, 0, errors.New("truncated dns rdata")
	}
	return rrType, rrClass, next, nil
}

func parseDNSQuery(msg []byte) (dnsQuery, error) {
	if len(msg) < 12 {
		return dnsQuery{}, errors.New("dns packet too short")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 {
		return dnsQuery{}, errors.New("packet is a response, not a query")
	}
	opcode := byte((flags >> 11) & 0x0f)
	rd := flags&0x0100 != 0
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	if opcode != 0 || qdCount != 1 {
		return dnsQuery{ID: id, Opcode: opcode, RD: rd}, errors.New("unsupported opcode or question count")
	}
	domain, nameEnd, err := parseDNSName(msg, 12)
	if err != nil {
		return dnsQuery{ID: id, Opcode: opcode, RD: rd}, err
	}
	if nameEnd+4 > len(msg) {
		return dnsQuery{ID: id, Opcode: opcode, RD: rd}, errors.New("truncated dns question")
	}
	qType := binary.BigEndian.Uint16(msg[nameEnd : nameEnd+2])
	qClass := binary.BigEndian.Uint16(msg[nameEnd+2 : nameEnd+4])
	qEnd := nameEnd + 4

	q := dnsQuery{
		ID:          id,
		Opcode:      opcode,
		RD:          rd,
		Domain:      strings.TrimSuffix(domain, "."),
		QType:       qType,
		QClass:      qClass,
		QuestionRaw: msg[12:qEnd],
		MaxUDPSize:  defaultUDPSize,
	}

	// Best-effort EDNS0 OPT detection from Additional section.
	off := qEnd
	ok := true
	for i := 0; i < anCount+nsCount; i++ {
		_, _, next, err := skipDNSRR(msg, off)
		if err != nil {
			ok = false
			break
		}
		off = next
	}
	if ok {
		for i := 0; i < arCount; i++ {
			rrType, rrClass, next, err := skipDNSRR(msg, off)
			if err != nil {
				break
			}
			if rrType == dnsTypeOPT {
				q.HasEDNS = true
				size := int(rrClass)
				if size < defaultUDPSize {
					size = defaultUDPSize
				}
				if size > maxEDNSUDPSize {
					size = maxEDNSUDPSize
				}
				q.MaxUDPSize = size
				break
			}
			off = next
		}
	}
	return q, nil
}

func buildDNSQuery(id uint16, domain string, qtype uint16) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return nil, errors.New("empty domain")
	}
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	labels := strings.Split(domain, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, errors.New("invalid domain label")
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	buf = append(buf, tail[:]...)
	return buf, nil
}

func buildDNSResponse(q dnsQuery, rcode byte, aa bool, answers []dnsAnswer) []byte {
	arCount := uint16(0)
	extraLen := 0
	if q.HasEDNS {
		arCount = 1
		extraLen = 11
	}
	buf := make([]byte, 12, 12+len(q.QuestionRaw)+len(answers)*28+extraLen)
	binary.BigEndian.PutUint16(buf[0:2], q.ID)
	b2 := byte(0x80) // QR=1, TC=0
	if aa {
		b2 |= 0x04
	}
	if q.RD {
		b2 |= 0x01
	}
	buf[2] = b2
	buf[3] = 0x80 | (rcode & 0x0f) // RA=1
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(buf[8:10], 0)
	binary.BigEndian.PutUint16(buf[10:12], arCount)

	buf = append(buf, q.QuestionRaw...)
	for _, ans := range answers {
		var hdr [12]byte
		hdr[0] = 0xc0
		hdr[1] = 0x0c // compression pointer to QNAME at offset 12
		binary.BigEndian.PutUint16(hdr[2:4], ans.Type)
		binary.BigEndian.PutUint16(hdr[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(hdr[6:10], ans.TTL)
		binary.BigEndian.PutUint16(hdr[10:12], uint16(len(ans.RData)))
		buf = append(buf, hdr[:]...)
		buf = append(buf, ans.RData...)
	}
	if q.HasEDNS {
		// Minimal OPT RR (type 41, UDP payload size 1232, flags 0, rdlen 0).
		buf = append(buf, 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	}
	return buf
}

func buildTruncatedResponse(q dnsQuery) []byte {
	buf := make([]byte, 12, 12+len(q.QuestionRaw))
	binary.BigEndian.PutUint16(buf[0:2], q.ID)
	b2 := byte(0x82) // QR=1, TC=1
	if q.RD {
		b2 |= 0x01
	}
	buf[2] = b2
	buf[3] = 0x80 // RA=1, NOERROR
	binary.BigEndian.PutUint16(buf[4:6], 1)
	buf = append(buf, q.QuestionRaw...)
	return buf
}

func buildHeaderError(msg []byte, rcode byte) []byte {
	if len(msg) < 12 {
		return nil
	}
	buf := make([]byte, 12)
	buf[0] = msg[0]
	buf[1] = msg[1]
	buf[2] = 0x80 | (msg[2] & 0x01)
	buf[3] = 0x80 | (rcode & 0x0f)
	return buf
}

func parseDNSAnswersIPs(resp []byte) ([]string, byte, error) {
	if len(resp) < 12 {
		return nil, rcodeServFail, errors.New("short dns response")
	}
	rcode := resp[3] & 0x0f
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		_, end, err := parseDNSName(resp, off)
		if err != nil || end+4 > len(resp) {
			return nil, rcode, errors.New("invalid question in response")
		}
		off = end + 4
	}
	var ips []string
	for i := 0; i < anCount; i++ {
		_, end, err := parseDNSName(resp, off)
		if err != nil || end+10 > len(resp) {
			break
		}
		rrType := binary.BigEndian.Uint16(resp[end : end+2])
		rdLen := int(binary.BigEndian.Uint16(resp[end+8 : end+10]))
		rdataStart := end + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(resp) {
			break
		}
		if rrType == dnsTypeA && rdLen == 4 {
			addr, ok := netip.AddrFromSlice(resp[rdataStart:rdataEnd])
			if ok {
				ips = append(ips, addr.String())
			}
		} else if rrType == dnsTypeAAAA && rdLen == 16 {
			addr, ok := netip.AddrFromSlice(resp[rdataStart:rdataEnd])
			if ok {
				ips = append(ips, addr.String())
			}
		}
		off = rdataEnd
	}
	return ips, rcode, nil
}

func exchangeUpstreams(ctx context.Context, upstreams []string, req []byte, q dnsQuery, viaTCP bool) ([]byte, string, error) {
	if len(upstreams) == 0 {
		return nil, "", errors.New("no upstream dns configured")
	}
	var lastErr error
	for i, upstream := range upstreams {
		remaining := time.Until(deadlineOr(ctx, time.Now().Add(upstreamBudget)))
		if remaining <= 20*time.Millisecond {
			if lastErr == nil {
				lastErr = context.DeadlineExceeded
			}
			break
		}
		attemptBudget := remaining
		if i < len(upstreams)-1 && attemptBudget > 650*time.Millisecond {
			attemptBudget = 650 * time.Millisecond
		}
		subCtx, cancel := context.WithTimeout(ctx, attemptBudget)
		var resp []byte
		var err error
		if viaTCP {
			resp, err = exchangeSingleTCP(subCtx, upstream, req, q.ID)
		} else {
			resp, err = exchangeSingleUDP(subCtx, upstream, req, q)
		}
		cancel()
		if err == nil {
			return resp, upstream, nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func deadlineOr(ctx context.Context, fallback time.Time) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return fallback
}

func exchangeSingleUDP(ctx context.Context, addr string, req []byte, q dnsQuery) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, maxEDNSUDPSize)
	n, _, flags, _, err := conn.(*net.UDPConn).ReadMsgUDP(buf, nil)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != q.ID || resp[2]&0x80 == 0 {
		return nil, errors.New("invalid upstream udp dns response")
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return buildTruncatedResponse(q), nil
	}
	return resp, nil
}

func exchangeSingleTCP(ctx context.Context, addr string, req []byte, qID uint16) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if len(req) > maxTCPMsgSize {
		return nil, errors.New("dns request too large for tcp")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(req)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size < 12 || size > maxTCPMsgSize {
		return nil, errors.New("invalid tcp dns response length")
	}
	resp := make([]byte, size)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(resp[0:2]) != qID || resp[2]&0x80 == 0 {
		return nil, errors.New("invalid upstream tcp dns response")
	}
	return resp, nil
}

type dnsTestResult struct {
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	Action    string   `json:"action"` // local | forward | blocked | upstream | error
	Rule      string   `json:"rule"`
	Answers   []string `json:"answers"`
	RCode     string   `json:"rcode"`
	Detail    string   `json:"detail"`
	LatencyMS float64  `json:"latency_ms"`
}

func rcodeName(code byte) string {
	switch code {
	case rcodeNoError:
		return "NOERROR"
	case rcodeFormErr:
		return "FORMERR"
	case rcodeServFail:
		return "SERVFAIL"
	case rcodeNXDomain:
		return "NXDOMAIN"
	case rcodeNotImp:
		return "NOTIMP"
	default:
		return fmt.Sprintf("RCODE%d", code)
	}
}

type dnsServer struct {
	store     *configStore
	telemetry *telemetry
	udpConn   net.PacketConn
	tcpLn     net.Listener

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	udpSem chan struct{}
	tcpSem chan struct{}
}

func newDNSServer(store *configStore, tel *telemetry, udpConn net.PacketConn, tcpLn net.Listener) *dnsServer {
	ctx, cancel := context.WithCancel(context.Background())
	return &dnsServer{
		store:     store,
		telemetry: tel,
		udpConn:   udpConn,
		tcpLn:     tcpLn,
		ctx:       ctx,
		cancel:    cancel,
		udpSem:    make(chan struct{}, maxUDPWorkers),
		tcpSem:    make(chan struct{}, maxTCPConns),
	}
}

func (s *dnsServer) Start() {
	if s.udpConn != nil {
		s.wg.Add(1)
		go s.serveUDP()
	}
	if s.tcpLn != nil {
		s.wg.Add(1)
		go s.serveTCP()
	}
}

func (s *dnsServer) Stop() {
	s.cancel()
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	s.wg.Wait()
}

func (s *dnsServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxEDNSUDPSize)
	for {
		n, addr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case s.udpSem <- struct{}{}:
			s.wg.Add(1)
			go func(peer net.Addr, req []byte) {
				defer s.wg.Done()
				defer func() { <-s.udpSem }()
				resp := s.handleQuery(s.ctx, req, false)
				if len(resp) > 0 {
					_, _ = s.udpConn.WriteTo(resp, peer)
				}
			}(addr, pkt)
		default:
			// Busy guard: drop silently so memory remains strictly bounded.
		}
	}
}

func (s *dnsServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case s.tcpSem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.tcpSem }()
				s.handleTCPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *dnsServer) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	var lenBuf [2]byte
	for {
		if s.ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		reqLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if reqLen < 12 || reqLen > maxTCPMsgSize {
			return
		}
		req := make([]byte, reqLen)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		resp := s.handleQuery(s.ctx, req, true)
		if len(resp) == 0 || len(resp) > maxTCPMsgSize {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(tcpIdleTimeout))
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (s *dnsServer) handleQuery(parentCtx context.Context, msg []byte, viaTCP bool) []byte {
	start := time.Now()
	q, err := parseDNSQuery(msg)
	if err != nil {
		if len(msg) >= 12 && msg[2]&0x80 == 0 {
			if q.Opcode != 0 {
				return buildHeaderError(msg, rcodeNotImp)
			}
			return buildHeaderError(msg, rcodeFormErr)
		}
		return nil
	}

	resp, action, detail := s.resolve(parentCtx, msg, q, viaTCP)
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	if s.telemetry != nil {
		s.telemetry.record(q.Domain, qtypeName(q.QType), action, detail, latency)
	}
	if !viaTCP && len(resp) > q.MaxUDPSize {
		return buildTruncatedResponse(q)
	}
	return resp
}

func (s *dnsServer) resolve(parentCtx context.Context, rawMsg []byte, q dnsQuery, viaTCP bool) (resp []byte, action, detail string) {
	if q.QClass == dnsClassIN || q.Domain == "localhost" {
		dec := s.store.evaluate(q.Domain)
		switch dec.kind {
		case matchLocal:
			answers := localAnswersForQuery(dec.host, q.QType)
			resp = buildDNSResponse(q, rcodeNoError, true, answers)
			if len(answers) > 0 {
				return resp, "local", fmt.Sprintf("命中本地域名 %s", dec.host.Domain)
			}
			return resp, "local", fmt.Sprintf("本地域名 %s（无此类型记录）", dec.host.Domain)

		case matchBlocked:
			if dec.blockMode == blockModeNXDomain {
				resp = buildDNSResponse(q, rcodeNXDomain, true, nil)
				return resp, "blocked", fmt.Sprintf("已拦截（%s）", dec.reason)
			}
			answers := zeroAnswersForQuery(q.QType)
			resp = buildDNSResponse(q, rcodeNoError, true, answers)
			return resp, "blocked", fmt.Sprintf("已拦截（%s）", dec.reason)

		case matchForward:
			ctx, cancel := context.WithTimeout(parentCtx, upstreamBudget)
			defer cancel()
			upResp, used, err := exchangeUpstreams(ctx, []string{dec.forward.Upstream}, rawMsg, q, viaTCP)
			if err != nil {
				return buildDNSResponse(q, rcodeServFail, false, nil), "error", fmt.Sprintf("条件转发 %s 失败", dec.forward.Upstream)
			}
			return upResp, "forward", fmt.Sprintf("后缀 %s → %s", dec.forward.Suffix, used)

		case matchUpstream:
			ctx, cancel := context.WithTimeout(parentCtx, upstreamBudget)
			defer cancel()
			upResp, used, err := exchangeUpstreams(ctx, dec.upstreams, rawMsg, q, viaTCP)
			if err != nil {
				return buildDNSResponse(q, rcodeServFail, false, nil), "error", "上游 DNS 暂不可达"
			}
			if dec.allowReason != "" {
				return upResp, "upstream", fmt.Sprintf("白名单放行 → %s", used)
			}
			return upResp, "upstream", fmt.Sprintf("经 %s 解析", used)
		}
	}

	// Non-IN queries go straight to default upstreams.
	upstreams := s.store.upstreamsSnapshot()
	ctx, cancel := context.WithTimeout(parentCtx, upstreamBudget)
	defer cancel()
	upResp, used, err := exchangeUpstreams(ctx, upstreams, rawMsg, q, viaTCP)
	if err != nil {
		return buildDNSResponse(q, rcodeServFail, false, nil), "error", "上游 DNS 暂不可达"
	}
	return upResp, "upstream", fmt.Sprintf("经 %s 解析", used)
}

func (s *dnsServer) testQuery(parentCtx context.Context, domain, qtypeStr string) (dnsTestResult, error) {
	norm, err := normalizeSuffix(domain)
	if err != nil {
		return dnsTestResult{}, err
	}
	qt, err := parseQType(qtypeStr)
	if err != nil {
		return dnsTestResult{}, err
	}
	req, err := buildDNSQuery(0x4a5b, norm, qt)
	if err != nil {
		return dnsTestResult{}, err
	}
	q, err := parseDNSQuery(req)
	if err != nil {
		return dnsTestResult{}, err
	}
	start := time.Now()
	dec := s.store.evaluate(norm)
	resp, action, detail := s.resolve(parentCtx, req, q, false)
	// The diagnostic client follows TC itself, like a DNS stub resolver.
	if len(resp) >= 12 && resp[2]&0x02 != 0 {
		resp, action, detail = s.resolve(parentCtx, req, q, true)
	}
	latency := round1(float64(time.Since(start).Microseconds()) / 1000.0)
	ips, rcode, _ := parseDNSAnswersIPs(resp)

	rule := "默认上游 DNS"
	switch dec.kind {
	case matchLocal:
		rule = dec.host.Domain
	case matchBlocked:
		rule = dec.reason
	case matchForward:
		rule = fmt.Sprintf("*.%s → %s", dec.forward.Suffix, dec.forward.Upstream)
	case matchUpstream:
		if dec.allowReason != "" {
			rule = fmt.Sprintf("白名单：%s", dec.allowReason)
		}
	}
	if ips == nil {
		ips = []string{}
	}
	return dnsTestResult{
		Domain:    norm,
		QType:     qtypeName(qt),
		Action:    action,
		Rule:      rule,
		Answers:   ips,
		RCode:     rcodeName(rcode),
		Detail:    detail,
		LatencyMS: latency,
	}, nil
}

func localAnswersForQuery(h HostEntry, qtype uint16) []dnsAnswer {
	ttl := h.TTL
	if ttl == 0 {
		ttl = defaultHostTTL
	}
	switch qtype {
	case dnsTypeA:
		if h.IPv4 == "" {
			return nil
		}
		addr, err := netip.ParseAddr(h.IPv4)
		if err != nil || !addr.Is4() {
			return nil
		}
		b := addr.As4()
		return []dnsAnswer{{Type: dnsTypeA, TTL: ttl, RData: b[:]}}
	case dnsTypeAAAA:
		if h.IPv6 == "" {
			return nil
		}
		addr, err := netip.ParseAddr(h.IPv6)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return nil
		}
		b := addr.As16()
		return []dnsAnswer{{Type: dnsTypeAAAA, TTL: ttl, RData: b[:]}}
	default:
		return nil
	}
}

func zeroAnswersForQuery(qtype uint16) []dnsAnswer {
	switch qtype {
	case dnsTypeA:
		return []dnsAnswer{{Type: dnsTypeA, TTL: defaultHostTTL, RData: []byte{0, 0, 0, 0}}}
	case dnsTypeAAAA:
		return []dnsAnswer{{Type: dnsTypeAAAA, TTL: defaultHostTTL, RData: make([]byte, 16)}}
	default:
		return nil
	}
}
