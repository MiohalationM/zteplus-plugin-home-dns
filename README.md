# ZTEPlus 家庭内网域名与 DNS 守护（Home DNS）

> 本仓库为 [ZTEPlus](https://github.com/MiohalationM/zteplus) 官方独立插件仓库（已标记 `zteplus-plugin` Topic，支持在 ZTEPlus 面板「插件市场」直接搜索、验签与一键安装更新）。

- **一键安装**：打开 ZTEPlus Web 控制台 → **插件中心 → 社区插件市场** → 搜索 `home-dns` → 下载并安装
- **手动安装**：前往本仓库 [GitHub Releases](https://github.com/MiohalationM/zteplus-plugin-home-dns/releases/latest) 下载 `.rpkg` 安装包（附带官方 Ed25519 公钥 `zteplus-official-plugins.pub`）
- **官方发布者公钥**：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`

---

# 家庭内网域名与 DNS 守护（`home-dns`）

给家里的路由器、NAS 与智能家居分配好记的内网域名（例如 `router.home`、`*.nas.home`），支持按域名后缀指定上游 DNS，并提供可选的家庭守护过滤与一键临时暂停。所有解析统计与最近记录都只保存在内存中，异常时由 ZTEPlus 毫秒级自动回落，不中断家庭网络。

## 核心功能

- **内网自定义域名**：支持精确域名与通配符子域名（如 `*.nas.home` 匹配所有子服务），可同时填写 IPv4 与 IPv6 地址；首次启动自带 `router.home` 指向当前路由器局域网地址，装完即可测试。
- **一键家庭守护过滤**：默认关闭，按需开启「短视频娱乐」「游戏娱乐」「青少年安全过滤」内置分类，或维护自定义拦截后缀与白名单；支持「暂停 30 分钟」和立即恢复，暂停状态仅保留在内存中。
- **自动复用宿主加密 DNS（ZTEPlus `v2.0.1+`）**：自动读取宿主注入的无环路回环上游 `RPKG_UPSTREAM_DNS`，未命中本地规则的外部查询优先走 ZTEPlus 优选加密上游（DoT/DoH）与 LRU 缓存；旧版宿主或宿主上游不可达时自动回退下方备用上游。
- **按后缀指定上游 DNS**：可将 `corp.local`、`ts.net` 等特定后缀交由对应内网 DNS 解析，其余请求走默认上游 DNS，并自动拦截会造成死循环的本机地址。
- **在线解析测试与近期记录**：面板内置「域名解析测试」，即时查看命中的规则与结果；最近 100 条解析记录与统计指标仅驻留内存，零日常闪存磨损。
- **范围灵活可控**：在 ZTEPlus 插件配置中可将本插件应用到「全屋」或「仅儿童设备」。

## 打包与离线校验

提供两种变体包（共享同一 `id` 与 `version`/`revision`）：

- **独立版 `home-dns-1.1.0-arm64.rpkg`**：内含 `bin/home-dns.xz`，兼容 ZTEPlus `v2.0.x` 与 `v2.1+`；若宿主已安装 `zteplus-box` 运行时（或使用精简内置宿主），启动脚本会自动优先复用共享代码页降低内存占用。
- **精简壳版 `home-dns-1.1.0-arm64-shared.rpkg`**：仅数 KiB、不含二进制载荷，要求 ZTEPlus `v2.1.0+` 并依赖 `zteplus-box`（`MiohalationM/zteplus-plugin-box >= 2.1.0`）。

```bash
# 运行离线单测、薄壳保护测试、双变体双次确定性打包以及 Go/Python 双端校验
ZTEPLUS_ROOT=/path/to/zteplus bash verify.sh

# 打包独立版 / 精简壳版 / 双变体（可选环境变量 RPKG_KEY / RPKG_PUB 启用 Ed25519 签名）
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh /tmp/home-dns-1.1.0-arm64.rpkg
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh --shared /tmp/home-dns-1.1.0-arm64-shared.rpkg
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh --all /tmp/out
```

## 目录与持久化

- `applet/`：导出 `func Main()` 的纯标准库多合一（`zteplus-box` / `zteplus-compact`）applet 包；`cmd/home-dns/main.go` 为薄入口。
- `bin/run.sh`：按 `RPKG_DEP_BIN` → `RPKG_BUILTIN_BOX` → `RPKG_SHARED_BOX` → `bin/home-dns.xz` 顺序启动，监听 HTTP（`127.0.0.1:${RPKG_ADMIN_PORT:-9118}`）与 DNS（`127.0.0.1:${RPKG_PLUGIN_DNS_PORT:-1056}`）；检测到 `RPKG_HOST_API` / `RPKG_HOST_TOKEN` 时自动非阻塞上报摘要（旧版宿主自动跳过）。
- `scripts/status.sh`：快捷操作「查看解析状态」，支持共享运行时与动态 `RPKG_ADMIN_PORT`。
- `${RPKG_DATA_DIR}/config.json`：仅在修改域名、守护规则或上游 DNS 时以 `0600` 原子写入，并严格检查 `/Plugin ≥ 2.5 MiB` 安全空间余量。
