package applet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	flashFloorBytes   = uint64(2621440) // 2.5 MiB safety floor
	flashMarginBytes  = uint64(65536)   // 64 KiB write margin
	configFileName    = "config.json"
	defaultHostTTL    = uint32(60)
	maxHostEntries    = 256
	maxForwardRules   = 64
	maxUpstreams      = 6
	maxListEntries    = 256
	maxNoteRunes      = 64
	blockModeZeroIP   = "zero_ip"
	blockModeNXDomain = "nxdomain"
)

var (
	errLowStorage = errors.New("路由器存储空间不足（需保留至少 2.5 MiB 安全余量）")
	errNotFound   = errors.New("未找到对应记录")
	errConflict   = errors.New("已存在相同记录")
)

type presetDef struct {
	ID          string
	Label       string
	Description string
	Domains     []string
}

type presetMeta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

var guardPresets = []presetDef{
	{
		ID:          "short_video",
		Label:       "短视频娱乐",
		Description: "常见短视频与直播平台域名",
		Domains: []string{
			"douyin.com", "iesdouyin.com", "douyincdn.com",
			"kuaishou.com", "kwai.com", "gifshow.com", "yximgs.com",
			"tiktok.com", "tiktokv.com", "tiktokcdn.com",
			"ixigua.com", "xigua.com",
		},
	},
	{
		ID:          "gaming",
		Label:       "游戏娱乐",
		Description: "常见游戏商店、下载与联机域名",
		Domains: []string{
			"steampowered.com", "steamcommunity.com", "steamstatic.com",
			"epicgames.com", "mihoyo.com", "hoyoverse.com", "yuanshen.com",
			"leagueoflegends.com", "riotgames.com", "battlenet.com.cn",
			"blizzard.com", "wegame.com.cn", "taptap.cn", "taptap.com",
		},
	},
	{
		ID:          "adult_safe",
		Label:       "青少年安全过滤",
		Description: "常见不适宜未成年人访问的域名分类",
		Domains: []string{
			"xxx", "adult", "porn",
			"pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
			"onlyfans.com", "chaturbate.com", "redtube.com", "youporn.com",
		},
	},
}

func presetMetaList() []presetMeta {
	out := make([]presetMeta, 0, len(guardPresets))
	for _, p := range guardPresets {
		out = append(out, presetMeta{
			ID:          p.ID,
			Label:       p.Label,
			Description: p.Description,
			Count:       len(p.Domains),
		})
	}
	return out
}

type HostEntry struct {
	ID      string `json:"id"`
	Domain  string `json:"domain"`
	IPv4    string `json:"ipv4,omitempty"`
	IPv6    string `json:"ipv6,omitempty"`
	TTL     uint32 `json:"ttl,omitempty"`
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

type ForwardRule struct {
	ID       string `json:"id"`
	Suffix   string `json:"suffix"`
	Upstream string `json:"upstream"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note,omitempty"`
}

type GuardConfig struct {
	Enabled      bool            `json:"enabled"`
	BlockMode    string          `json:"block_mode"`
	Presets      map[string]bool `json:"presets"`
	CustomBlocks []string        `json:"custom_blocks"`
	Allowlist    []string        `json:"allowlist"`
}

type Config struct {
	Hosts     []HostEntry   `json:"hosts"`
	Forwards  []ForwardRule `json:"forwards"`
	Upstreams []string      `json:"upstreams"`
	Guard     GuardConfig   `json:"guard"`
}

type matchKind int

const (
	matchUpstream matchKind = iota
	matchLocal
	matchBlocked
	matchForward
)

type evalDecision struct {
	kind        matchKind
	host        HostEntry
	forward     ForwardRule
	upstreams   []string
	blockMode   string
	reason      string
	allowReason string
}

type storeOptions struct {
	lanIP           string
	hostDNSPort     int
	hostUpstreamDNS string
	selfDNSPort     int
	selfDNSAddr     string
	freeSpaceFn     func(dir string) (uint64, error)
	nowFn           func() time.Time
}

type configStore struct {
	dataDir         string
	lanIP           netip.Addr
	lanIPStr        string
	hostDNSPort     int
	hostUpstreamDNS string
	selfDNSPort     int
	selfDNSIP       netip.Addr
	freeSpaceFn     func(dir string) (uint64, error)
	nowFn           func() time.Time
	saveSeq         atomic.Uint64

	mu                     sync.RWMutex
	cfg                    Config
	pausedUntil            int64 // in-memory Unix seconds; never written to flash
	allowLoopbackUpstreams bool  // only enabled by offline unit tests
}

func defaultFreeSpaceFn(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

func defaultUpstreams() []string {
	return []string{"223.5.5.5:53", "119.29.29.29:53"}
}

func defaultGuardConfig() GuardConfig {
	presets := make(map[string]bool, len(guardPresets))
	for _, p := range guardPresets {
		presets[p.ID] = false
	}
	return GuardConfig{
		Enabled:      false,
		BlockMode:    blockModeZeroIP,
		Presets:      presets,
		CustomBlocks: []string{},
		Allowlist:    []string{},
	}
}

func defaultConfig(lanIP string) Config {
	return Config{
		Hosts: []HostEntry{
			{
				ID:      "h-router",
				Domain:  "router.home",
				IPv4:    lanIP,
				TTL:     defaultHostTTL,
				Enabled: true,
				Note:    "路由器管理后台",
			},
		},
		Forwards:  []ForwardRule{},
		Upstreams: defaultUpstreams(),
		Guard:     defaultGuardConfig(),
	}
}

func cloneConfig(c Config) Config {
	out := Config{
		Hosts:     make([]HostEntry, len(c.Hosts)),
		Forwards:  make([]ForwardRule, len(c.Forwards)),
		Upstreams: slices.Clone(c.Upstreams),
		Guard: GuardConfig{
			Enabled:      c.Guard.Enabled,
			BlockMode:    c.Guard.BlockMode,
			Presets:      make(map[string]bool, len(guardPresets)),
			CustomBlocks: slices.Clone(c.Guard.CustomBlocks),
			Allowlist:    slices.Clone(c.Guard.Allowlist),
		},
	}
	copy(out.Hosts, c.Hosts)
	copy(out.Forwards, c.Forwards)
	for _, p := range guardPresets {
		out.Guard.Presets[p.ID] = c.Guard.Presets[p.ID]
	}
	if out.Hosts == nil {
		out.Hosts = []HostEntry{}
	}
	if out.Forwards == nil {
		out.Forwards = []ForwardRule{}
	}
	if out.Upstreams == nil {
		out.Upstreams = defaultUpstreams()
	}
	if out.Guard.CustomBlocks == nil {
		out.Guard.CustomBlocks = []string{}
	}
	if out.Guard.Allowlist == nil {
		out.Guard.Allowlist = []string{}
	}
	return out
}

func parseHostUpstreamDNS(raw string, selfDNSPort, hostDNSPort int) string {
	val := strings.TrimSpace(raw)
	if val == "" {
		return ""
	}
	ap, err := netip.ParseAddrPort(val)
	if err != nil {
		return ""
	}
	addr := ap.Addr().Unmap()
	port := int(ap.Port())
	if !addr.IsLoopback() || port <= 0 || port == selfDNSPort || port == hostDNSPort {
		return ""
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(port))
}

func newConfigStore(dataDir string, opts storeOptions) (*configStore, error) {
	lanStr := strings.TrimSpace(opts.lanIP)
	lanAddr, err := netip.ParseAddr(lanStr)
	if err != nil || !lanAddr.Is4() {
		lanStr = "192.168.5.1"
		lanAddr = netip.MustParseAddr(lanStr)
	}
	hostPort := opts.hostDNSPort
	if hostPort <= 0 || hostPort > 65535 {
		hostPort = 1054
	}
	selfPort := opts.selfDNSPort
	if selfPort <= 0 || selfPort > 65535 {
		selfPort = 1056
	}
	var selfIP netip.Addr
	if opts.selfDNSAddr != "" {
		if h, _, err := net.SplitHostPort(opts.selfDNSAddr); err == nil {
			if a, err := netip.ParseAddr(h); err == nil {
				selfIP = a
			}
		}
	}
	freeFn := opts.freeSpaceFn
	if freeFn == nil {
		freeFn = defaultFreeSpaceFn
	}
	nowFn := opts.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &configStore{
		dataDir:         dataDir,
		lanIP:           lanAddr,
		lanIPStr:        lanStr,
		hostDNSPort:     hostPort,
		hostUpstreamDNS: parseHostUpstreamDNS(opts.hostUpstreamDNS, selfPort, hostPort),
		selfDNSPort:     selfPort,
		selfDNSIP:       selfIP,
		freeSpaceFn:     freeFn,
		nowFn:           nowFn,
		cfg:             defaultConfig(lanStr),
	}

	if dataDir != "" {
		path := filepath.Join(dataDir, configFileName)
		raw, err := os.ReadFile(path)
		if err == nil {
			var loaded Config
			if err := json.Unmarshal(raw, &loaded); err != nil {
				return nil, fmt.Errorf("解析配置文件失败：%w", err)
			}
			s.normalizeLoaded(&loaded)
			s.cfg = loaded
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("读取配置文件失败：%w", err)
		}
	}
	return s, nil
}

func (s *configStore) normalizeLoaded(c *Config) {
	if c.Hosts == nil {
		c.Hosts = []HostEntry{}
	}
	for i := range c.Hosts {
		if c.Hosts[i].TTL == 0 {
			c.Hosts[i].TTL = defaultHostTTL
		}
		c.Hosts[i].Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Hosts[i].Domain)), ".")
	}
	if c.Forwards == nil {
		c.Forwards = []ForwardRule{}
	}
	for i := range c.Forwards {
		c.Forwards[i].Suffix = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Forwards[i].Suffix)), ".")
	}
	if len(c.Upstreams) == 0 {
		c.Upstreams = defaultUpstreams()
	}
	if c.Guard.BlockMode != blockModeNXDomain {
		c.Guard.BlockMode = blockModeZeroIP
	}
	normPresets := make(map[string]bool, len(guardPresets))
	for _, p := range guardPresets {
		normPresets[p.ID] = c.Guard.Presets[p.ID]
	}
	c.Guard.Presets = normPresets
	if c.Guard.CustomBlocks == nil {
		c.Guard.CustomBlocks = []string{}
	}
	if c.Guard.Allowlist == nil {
		c.Guard.Allowlist = []string{}
	}
}

func (s *configStore) persistLocked(next Config) error {
	if s.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return fmt.Errorf("创建配置目录失败：%w", err)
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置失败：%w", err)
	}
	data = append(data, '\n')
	free, err := s.freeSpaceFn(s.dataDir)
	if err != nil {
		return fmt.Errorf("检测存储空间失败：%w", err)
	}
	if free < flashFloorBytes+max(flashMarginBytes, uint64(len(data))+16*1024) {
		return errLowStorage
	}

	seq := s.saveSeq.Add(1)
	tmp := filepath.Join(s.dataDir, fmt.Sprintf(".%s.tmp.%d.%d", configFileName, os.Getpid(), seq))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("写入临时配置失败：%w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("写入配置失败：%w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("设置配置权限失败：%w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("同步配置失败：%w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("关闭临时配置失败：%w", err)
	}
	target := filepath.Join(s.dataDir, configFileName)
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("更新配置文件失败：%w", err)
	}
	cleanup = false
	return nil
}

func (s *configStore) snapshot() (Config, bool, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	paused, rem := s.pauseStateLocked()
	return cloneConfig(s.cfg), paused, rem
}

func (s *configStore) effectiveUpstreamsLocked() []string {
	if s.hostUpstreamDNS == "" {
		return slices.Clone(s.cfg.Upstreams)
	}
	out := make([]string, 0, len(s.cfg.Upstreams)+1)
	out = append(out, s.hostUpstreamDNS)
	for _, u := range s.cfg.Upstreams {
		if u != s.hostUpstreamDNS {
			out = append(out, u)
		}
	}
	return out
}

func (s *configStore) upstreamsSnapshot() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.effectiveUpstreamsLocked()
}

func (s *configStore) pauseStateLocked() (bool, int64) {
	if s.pausedUntil <= 0 {
		return false, 0
	}
	rem := s.pausedUntil - s.nowFn().Unix()
	if rem <= 0 {
		return false, 0
	}
	return true, rem
}

func (s *configStore) setPauseMinutes(minutes int) (bool, int64, error) {
	if minutes < 0 || minutes > 1440 {
		return false, 0, errors.New("暂停时长需在 0 至 1440 分钟之间")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if minutes == 0 {
		s.pausedUntil = 0
		return false, 0, nil
	}
	s.pausedUntil = s.nowFn().Add(time.Duration(minutes) * time.Minute).Unix()
	paused, rem := s.pauseStateLocked()
	return paused, rem, nil
}

func (s *configStore) evaluate(domain string) evalDecision {
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	// Host readiness probes must work before WAN connectivity and with old configs.
	if q == "localhost" {
		return evalDecision{kind: matchLocal, host: HostEntry{
			Domain: q, IPv4: "127.0.0.1", IPv6: "::1", Enabled: true,
		}}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	// 1. Local Hosts: exact match wins over wildcard; longest wildcard wins.
	var bestWild HostEntry
	bestWildLen := 0
	for _, h := range s.cfg.Hosts {
		if !h.Enabled {
			continue
		}
		if strings.HasPrefix(h.Domain, "*.") {
			suffix := h.Domain[2:]
			if strings.HasSuffix(q, "."+suffix) && len(suffix) > bestWildLen {
				bestWild = h
				bestWildLen = len(suffix)
			}
			continue
		}
		if q == h.Domain {
			return evalDecision{kind: matchLocal, host: h}
		}
	}
	if bestWildLen > 0 {
		return evalDecision{kind: matchLocal, host: bestWild}
	}

	// 2. Family Guard (only when enabled and not temporarily paused).
	allowReason := ""
	paused, _ := s.pauseStateLocked()
	if s.cfg.Guard.Enabled && !paused {
		for _, allow := range s.cfg.Guard.Allowlist {
			if matchesSuffix(q, allow) {
				allowReason = allow
				break
			}
		}
		if allowReason == "" {
			for _, preset := range guardPresets {
				if !s.cfg.Guard.Presets[preset.ID] {
					continue
				}
				for _, d := range preset.Domains {
					if matchesSuffix(q, d) {
						return evalDecision{
							kind:      matchBlocked,
							blockMode: s.cfg.Guard.BlockMode,
							reason:    preset.Label,
						}
					}
				}
			}
			for _, rule := range s.cfg.Guard.CustomBlocks {
				if matchesSuffix(q, rule) {
					return evalDecision{
						kind:      matchBlocked,
						blockMode: s.cfg.Guard.BlockMode,
						reason:    "自定义拦截：" + rule,
					}
				}
			}
		}
	}

	// 3. Conditional Forwarders (longest suffix match wins).
	var bestFwd ForwardRule
	bestFwdLen := 0
	for _, f := range s.cfg.Forwards {
		if !f.Enabled {
			continue
		}
		if matchesSuffix(q, f.Suffix) && len(f.Suffix) > bestFwdLen {
			bestFwd = f
			bestFwdLen = len(f.Suffix)
		}
	}
	if bestFwdLen > 0 {
		return evalDecision{kind: matchForward, forward: bestFwd, allowReason: allowReason}
	}

	// 4. Default Upstreams (prefer host loopback bridge when provided by ZTEPlus v2.0.1+).
	return evalDecision{
		kind:        matchUpstream,
		upstreams:   s.effectiveUpstreamsLocked(),
		allowReason: allowReason,
	}
}

func matchesSuffix(domain, suffix string) bool {
	if domain == "" || suffix == "" {
		return false
	}
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func generateID(prefix string) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}

func normalizeDomainLabelSet(domain string) error {
	if len(domain) == 0 || len(domain) > 253 {
		return errors.New("域名长度需在 1 至 253 个字符之间")
	}
	labels := strings.Split(domain, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return errors.New("域名格式不正确，请只填写域名（如 router.home）")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return errors.New("域名每段不能以连字符开头或结尾")
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
			if !ok {
				return errors.New("域名仅支持字母、数字、连字符和点号")
			}
		}
	}
	return nil
}

func normalizeHostDomain(raw string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" {
		return "", errors.New("请填写域名")
	}
	if strings.HasPrefix(d, "*.") {
		rest := d[2:]
		if strings.Contains(rest, "*") {
			return "", errors.New("通配符仅支持写在最左侧，例如 *.nas.home")
		}
		if err := normalizeDomainLabelSet(rest); err != nil {
			return "", err
		}
		return "*." + rest, nil
	}
	if strings.Contains(d, "*") {
		return "", errors.New("通配符仅支持写在最左侧，例如 *.nas.home")
	}
	if err := normalizeDomainLabelSet(d); err != nil {
		return "", err
	}
	return d, nil
}

func normalizeSuffix(raw string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	if d == "" {
		return "", errors.New("请填写有效域名后缀")
	}
	if strings.Contains(d, "*") {
		return "", errors.New("域名后缀不支持通配符 *")
	}
	if err := normalizeDomainLabelSet(d); err != nil {
		return "", err
	}
	return d, nil
}

func normalizeHostEntry(in HostEntry, requireID string) (HostEntry, error) {
	domain, err := normalizeHostDomain(in.Domain)
	if err != nil {
		return HostEntry{}, err
	}
	ipv4 := strings.TrimSpace(in.IPv4)
	ipv6 := strings.TrimSpace(in.IPv6)
	if ipv4 == "" && ipv6 == "" {
		return HostEntry{}, errors.New("请至少填写 IPv4 或 IPv6 地址")
	}
	if ipv4 != "" {
		a, err := netip.ParseAddr(ipv4)
		if err != nil || !a.Is4() {
			return HostEntry{}, errors.New("IPv4 地址格式不正确")
		}
		ipv4 = a.String()
	}
	if ipv6 != "" {
		a, err := netip.ParseAddr(ipv6)
		if err != nil || !a.Is6() || a.Is4In6() {
			return HostEntry{}, errors.New("IPv6 地址格式不正确")
		}
		ipv6 = a.String()
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = defaultHostTTL
	}
	if ttl < 10 {
		ttl = 10
	}
	if ttl > 86400 {
		ttl = 86400
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > maxNoteRunes {
		note = string([]rune(note)[:maxNoteRunes])
	}
	id := requireID
	if id == "" {
		id = generateID("h")
	}
	return HostEntry{
		ID:      id,
		Domain:  domain,
		IPv4:    ipv4,
		IPv6:    ipv6,
		TTL:     ttl,
		Enabled: in.Enabled,
		Note:    note,
	}, nil
}

func (s *configStore) validateUpstream(raw string) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", errors.New("上游 DNS 地址不能为空")
	}
	host := val
	portNum := 53
	if strings.Contains(val, ":") {
		if a, err := netip.ParseAddr(val); err == nil {
			// Bare IPv6 address without port.
			host = a.String()
			portNum = 53
		} else {
			h, p, err := net.SplitHostPort(val)
			if err != nil {
				return "", errors.New("上游 DNS 格式应为 IP 或 IP:端口（如 223.5.5.5:53）")
			}
			host = h
			pn, err := strconv.Atoi(p)
			if err != nil || pn < 1 || pn > 65535 {
				return "", errors.New("上游 DNS 端口号需在 1 至 65535 之间")
			}
			portNum = pn
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("上游 DNS 请填写 IPv4 或 IPv6 地址（如 223.5.5.5:53）")
	}
	addr = addr.Unmap()
	if !s.allowLoopbackUpstreams {
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			return "", errors.New("不能使用本机回环或未指定地址作为上游 DNS，以免形成解析循环")
		}
		if addr == s.lanIP && (portNum == 53 || portNum == s.hostDNSPort || portNum == s.selfDNSPort) {
			return "", errors.New("不能将路由器自身 DNS 设为上游，以免形成解析循环")
		}
		if s.selfDNSIP.IsValid() && addr == s.selfDNSIP && portNum == s.selfDNSPort {
			return "", errors.New("不能将本插件自身监听地址设为上游 DNS")
		}
	}
	if portNum == s.selfDNSPort && (addr == s.lanIP || addr.IsLoopback() || addr.IsUnspecified()) && !s.allowLoopbackUpstreams {
		return "", errors.New("不能将本插件自身端口设为上游 DNS")
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(portNum)), nil
}

func (s *configStore) addHost(in HostEntry) (HostEntry, error) {
	entry, err := normalizeHostEntry(in, "")
	if err != nil {
		return HostEntry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cfg.Hosts) >= maxHostEntries {
		return HostEntry{}, fmt.Errorf("自定义域名数量已达上限（%d 条）", maxHostEntries)
	}
	for _, h := range s.cfg.Hosts {
		if h.Domain == entry.Domain {
			return HostEntry{}, errConflict
		}
	}
	next := cloneConfig(s.cfg)
	next.Hosts = append(next.Hosts, entry)
	if err := s.persistLocked(next); err != nil {
		return HostEntry{}, err
	}
	s.cfg = next
	return entry, nil
}

func (s *configStore) updateHost(id string, in HostEntry) (HostEntry, error) {
	entry, err := normalizeHostEntry(in, id)
	if err != nil {
		return HostEntry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, h := range s.cfg.Hosts {
		if h.ID == id {
			idx = i
		} else if h.Domain == entry.Domain {
			return HostEntry{}, errConflict
		}
	}
	if idx < 0 {
		return HostEntry{}, errNotFound
	}
	next := cloneConfig(s.cfg)
	next.Hosts[idx] = entry
	if err := s.persistLocked(next); err != nil {
		return HostEntry{}, err
	}
	s.cfg = next
	return entry, nil
}

func (s *configStore) deleteHost(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, h := range s.cfg.Hosts {
		if h.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errNotFound
	}
	next := cloneConfig(s.cfg)
	next.Hosts = append(next.Hosts[:idx], next.Hosts[idx+1:]...)
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.cfg = next
	return nil
}

func (s *configStore) addForward(in ForwardRule) (ForwardRule, error) {
	suffix, err := normalizeSuffix(in.Suffix)
	if err != nil {
		return ForwardRule{}, err
	}
	upstream, err := s.validateUpstream(in.Upstream)
	if err != nil {
		return ForwardRule{}, err
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > maxNoteRunes {
		note = string([]rune(note)[:maxNoteRunes])
	}
	rule := ForwardRule{
		ID:       generateID("f"),
		Suffix:   suffix,
		Upstream: upstream,
		Enabled:  in.Enabled,
		Note:     note,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cfg.Forwards) >= maxForwardRules {
		return ForwardRule{}, fmt.Errorf("条件转发规则数量已达上限（%d 条）", maxForwardRules)
	}
	for _, f := range s.cfg.Forwards {
		if f.Suffix == rule.Suffix {
			return ForwardRule{}, errConflict
		}
	}
	next := cloneConfig(s.cfg)
	next.Forwards = append(next.Forwards, rule)
	if err := s.persistLocked(next); err != nil {
		return ForwardRule{}, err
	}
	s.cfg = next
	return rule, nil
}

func (s *configStore) deleteForward(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, f := range s.cfg.Forwards {
		if f.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errNotFound
	}
	next := cloneConfig(s.cfg)
	next.Forwards = append(next.Forwards[:idx], next.Forwards[idx+1:]...)
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.cfg = next
	return nil
}

func normalizeSuffixSlice(in []string, label string) ([]string, error) {
	if len(in) > maxListEntries {
		return nil, fmt.Errorf("%s最多支持 %d 条", label, maxListEntries)
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		d, err := normalizeSuffix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%s中的「%s」格式不正确：%w", label, trimmed, err)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *configStore) updateGuard(in GuardConfig) (GuardConfig, error) {
	mode := strings.TrimSpace(in.BlockMode)
	if mode == "" {
		mode = blockModeZeroIP
	}
	if mode != blockModeZeroIP && mode != blockModeNXDomain {
		return GuardConfig{}, errors.New("不支持的拦截返回方式")
	}
	presets := make(map[string]bool, len(guardPresets))
	for _, p := range guardPresets {
		presets[p.ID] = in.Presets[p.ID]
	}
	custom, err := normalizeSuffixSlice(in.CustomBlocks, "自定义拦截列表")
	if err != nil {
		return GuardConfig{}, err
	}
	allow, err := normalizeSuffixSlice(in.Allowlist, "白名单")
	if err != nil {
		return GuardConfig{}, err
	}
	g := GuardConfig{
		Enabled:      in.Enabled,
		BlockMode:    mode,
		Presets:      presets,
		CustomBlocks: custom,
		Allowlist:    allow,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneConfig(s.cfg)
	next.Guard = g
	if err := s.persistLocked(next); err != nil {
		return GuardConfig{}, err
	}
	s.cfg = next
	return cloneConfig(next).Guard, nil
}

func (s *configStore) updateUpstreams(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, errors.New("请至少保留一个默认上游 DNS")
	}
	if len(list) > maxUpstreams {
		return nil, fmt.Errorf("默认上游 DNS 最多支持 %d 个", maxUpstreams)
	}
	seen := make(map[string]bool, len(list))
	clean := make([]string, 0, len(list))
	for _, item := range list {
		if strings.TrimSpace(item) == "" {
			continue
		}
		addr, err := s.validateUpstream(item)
		if err != nil {
			return nil, err
		}
		if !seen[addr] {
			seen[addr] = true
			clean = append(clean, addr)
		}
	}
	if len(clean) == 0 {
		return nil, errors.New("请至少保留一个默认上游 DNS")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneConfig(s.cfg)
	next.Upstreams = clean
	if err := s.persistLocked(next); err != nil {
		return nil, err
	}
	s.cfg = next
	return slices.Clone(clean), nil
}
