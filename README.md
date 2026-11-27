# 内网 DNSSEC Ed25519 ZSK 换钥演练台

用 **Flask + dnspython + cryptography** 实现的三进程 DNSSEC 换钥演练系统：

- `auth`：独立权威进程，提供 **UDP DNS** 与 HTTP 管理接口，使用持久卷保存区、密钥、阶段、首次生效时刻和演练时钟。
- `admin`：Flask 管理网页与编排器，通过 **HTTP 逐阶段发布** 到权威端，使用独立持久卷保存计划、账本和待恢复操作。
- `client`：独立 UDP 缓存/验签/试查服务，使用第三个持久卷保存 DNSKEY 与 A/RRSIG 两类缓存。

样例区为 `roll.test.`，其中 `www.roll.test.` 有 **20 条同名 A 记录**（`10.20.0.1`–`10.20.0.20`）。KSK 固定为演示信任锚，只轮换 Ed25519 ZSK。

## 快速开始

```bash
docker compose up --build
```

打开：

- 管理/换钥页：<http://localhost:8080/>
- 客户端缓存与验签页：<http://localhost:8082/>
- 权威端状态：<http://localhost:8081/state>
- UDP DNS：`127.0.0.1:5353/udp`

例如：

```bash
dig @127.0.0.1 -p 5353 www.roll.test A
dig @127.0.0.1 -p 5353 roll.test DNSKEY
```

管理页填写：

1. DNSKEY TTL（秒）
2. A/RRSIG TTL（秒）
3. 完整 UDP/DNS 应答字节上限
4. 从开始时刻计算的撤旧期限（秒）
5. 换钥策略：`auto`（默认，优先单签）/ `single_sign`（仅单签等待）/ `double_sign`（仅 A 双签过渡）

然后点击“校验并开始/重置演练”，再用时钟按钮推进并自动发布到点阶段。

**开始演练不会清空客户端缓存，也不会重置权威端。** 客户端在样例区已查到的 DNSKEY 与 A/RRSIG 各按**取到时记录的原始 TTL** 自然到期；表单填写的新 TTL 只作用于开练后新取的记录，不能提前作废旧缓存。只有手动点击“重置全部演练”才会显式清缓存并回到 `original`。

## 两种换钥策略

权威端支持两种 RFC 6781 风格的 ZSK 轮换，按“完整 UDP 应答上限 + 撤旧期限 + 开练前仍未到期的真实缓存”分别评估，**只要有一种可行就允许开练**；两种都不可行时不发布第一阶段，原区与客户端缓存照旧，页面/账本给出各自原因。

### 策略一：单签等待（pre-publish + 两段 TTL 等待）

任一时刻每个 RRset 只有一个 RRSIG，应答最小：

| 阶段 | DNSKEY RRset | `www` 的 A/RRSIG |
|---|---|---|
| `original` | KSK + 旧 ZSK | 旧 ZSK 签名 |
| `prepublished` | KSK + 旧 ZSK + 新 ZSK | 仍由旧 ZSK 签名 |
| `swapped` | KSK + 旧 ZSK + 新 ZSK | 改用新 ZSK 签名 |
| `retired` | KSK + 新 ZSK | 新 ZSK 签名 |

- `prepublished → swapped` 必须等**所有不含新 ZSK 的 DNSKEY 缓存**到期：取 `max(开练前旧 DNSKEY 缓存到期+1, 预发布生效 + 新 DNSKEY TTL+1)`。
- `swapped → retired` 必须等**所有仅旧 ZSK 签名的 A/RRSIG 缓存**到期：取 `max(开练前旧 A 缓存到期+1, 切换生效 + 新 A TTL+1)`。
- 因此“旧 DNSKEY × 新签名”“新 DNSKEY × 旧签名”两种密码学不成立的组合在时间上不可能同时未过期。

### 策略二：A 双签过渡（double RRSIG）

切换瞬间 A RRset 同时带**旧 ZSK 与新 ZSK 两个 RRSIG**，客户端持有旧-only 或新-only DNSKEY 缓存都能验过其中一个签名，无需“先切签名再等”的窗口：

| 阶段 | DNSKEY RRset | `www` 的 A/RRSIG |
|---|---|---|
| `original` | KSK + 旧 ZSK | 旧 ZSK 单签 |
| `ds_transition` | KSK + 旧 ZSK + 新 ZSK | **旧 ZSK + 新 ZSK 双 RRSIG** |
| `ds_retired` | KSK + 新 ZSK | 新 ZSK 单签 |

撤旧时一次性同时删除旧 DNSKEY 与旧 RRSIG，安全撤旧时刻取：

`max(过渡生效 + DNSKEY TTL+1, 过渡生效 + A TTL+1, 开练前旧 DNSKEY 到期+1, 开练前旧 A 到期+1)`

该时刻之后，任何仍未过期的 DNSKEY 缓存（旧-only/双/新-only）与 A 缓存（旧签/双签/新签）组合都能真实验签。双签代价是过渡阶段 A 应答更大（见下表），所以 `auto` 在两种都可行时优先单签。

### 自动选择与“都不可行”

- `auto`：单签在限额与期限内可行就选单签（应答更小）；单签不可行而双签可行时自动选双签。
- 显式指定 `single_sign`/`double_sign` 时，只接受该策略；该策略不可行即拒绝。
- 两种都不可行（例如 cap=400 时单签 456B、双签 561B 都超限；或期限短于两种方案的安全等待）时返回具体原因，权威端保持 `original`，不动缓存。

## 实测报文大小（20 条同名 A，dnspython wire 编码）

Ed25519 公钥和签名长度固定，实测：

| 阶段 | DNSKEY+RRSIG 完整 DNS 应答 | A(20)+RRSIG 完整 DNS 应答 | 加 8B UDP 头的数据报 |
|---|---:|---:|---:|
| `original` | 228 B | 456 B | 464 B |
| `prepublished` / `swapped` | 276 B | 456 B | 464 B |
| `retired` / `ds_retired` | 228 B | 456 B | 464 B |
| `ds_transition`（双 RRSIG） | 276 B | **561 B** | **569 B** |

双签过渡比单签正好多一个 105 B 的 Ed25519 RRSIG（456 → 561）。因此：

- cap=455：单签 456B 超限、双签 561B 超限，两种都不可行；
- 456 ≤ cap ≤ 560：单签可行、双签超限，`auto` 选单签；
- cap ≥ 561：两种都放得下，`auto` 仍优先单签，需要时可显式选双签。

权威 UDP 服务端对每个应答再按计划 cap 兜底：若计算结果超限则不发应答内容而置 TC 截断，绝不在线上发出超上限报文（可行性校验正常时不会走到该分支）。页面同时显示加 8 字节 UDP 头后的数据报长度。

## 信任锚与真实验签

固定 KSK 由以下演示种子确定性生成：

```text
SHA256("intranet-dnssec-rollover-demo/fixed-ksk/v1")
```

- 算法：Ed25519 / DNSSEC algorithm 15
- Flags：257（KSK + SEP）
- 当前固定 key tag：`56296`

客户端内置同一固定信任锚。验签不是状态模拟：代码按 RFC 4034 构造 canonical RRset 和 RRSIG signed data，再用 `cryptography` 的 `Ed25519PublicKey.verify()` 实际验证；同时调用 `dns.dnssec.validate()` 做 dnspython 原生交叉验证：

1. 用 KSK 验证 DNSKEY RRset 的 RRSIG；
2. 从缓存 DNSKEY 中按 key tag/algorithm 找 ZSK；
3. 用该 ZSK 验证 A RRset 的 RRSIG；
4. 固定信任锚公钥指纹/公钥必须出现在 DNSKEY RRset 中，避免只信任任意 DNSKEY。

KSK 私钥固定在源码中只是为了让所有容器和测试拥有一致信任锚；这是演示取舍，不是生产 KMS/HSM 方案。

## 缓存与演练时钟

权威端持久保存整数“演练时刻”。管理端和客户端都从 `http://auth:8081/state` 读取该时刻，因此：

- 推进时钟不需要真实等待 TTL；
- 缓存保存 `fetched_at`、原始 `ttl`、`expires_at`；
- 只有 `drill_now >= expires_at` 时才经 UDP 重查；
- 管理进程停止时，仍可直接调权威端 HTTP 推进时钟，并通过客户端 UDP/HTTP 试查；
- 缓存到期时间不随管理进程或容器重启改变；
- 开练时管理端把客户端仍未到期的两类缓存快照（`fetched_at/ttl/expires_at`）随计划提交，权威端据此把开练前旧缓存的到期时刻纳入调度，因此切换/撤旧时刻同时受“原区取到 TTL”和“表单新 TTL”约束，取更晚者。

客户端把完整 UDP 原始报文以 Base64 写入 `/data/client-cache.json`，重启后仍可按原时刻判断到期。`/api/cache/clear` 仅由页面“清空本地缓存/重置全部演练”显式调用，换钥流程本身不会调用它。

## 故障注入与中断恢复

管理页第 3 栏支持：

- **模拟阶段不生效**：权威端收到请求但拒绝且不落盘，阶段不变；清除故障后点“立即对账/自动接续”即可。
- **生效后丢回执（一次）**：权威端先持久化目标阶段和首次生效时刻，再通过设置 `SO_LINGER(0)` 并关闭 Werkzeug 原始 socket 模拟回执丢失；管理端记录“回执/传输丢失”，之后以权威端状态为准。
- **SIGKILL 中止管理进程**：页面按钮在 0.25 秒后向当前管理进程发 `SIGKILL`。Compose 中管理服务设置为不自动重启，便于观察停机；恢复用：

```bash
docker compose start admin
```

也可以直接用 Docker：

```bash
docker compose kill admin
# 管理端停机期间：
curl -X POST http://localhost:8081/clock/advance \
  -H 'Content-Type: application/json' -d '{"seconds":5}'
curl -X POST http://localhost:8082/api/probe \
  -H 'Content-Type: application/json' -d '{}'
# 恢复：
docker compose start admin
```

管理端启动时会重试连接权威端并自动对账。权威端的 `phase` 与 `first_effective` 是唯一事实源；已生效阶段使用 `setdefault` 保留第一次时刻，重复 `/publish` 为幂等 ACK，不会把同一阶段计算两次。

## 持久卷

`docker-compose.yml` 创建：

- `auth-data` → `/data/auth-state.json`：固定/生成密钥、区参数、当前阶段、每阶段首次生效演练时刻、时钟、发布记录、故障模式。
- `admin-data` → `/data/admin-state.json`：已接受参数、待发布操作、最近权威状态、判断结果和操作账本。
- `client-data` → `/data/client-cache.json`：DNSKEY 与 A/RRSIG 的原始 UDP 报文缓存及原始到期时刻。

`docker compose down` 保留命名卷；`docker compose down -v` 会删除它们并重新生成非固定 ZSK（固定 KSK 不变）。

## 自测

脚本：`scripts/selftest.py`。

在已安装依赖的主机上：

```bash
pip install -r requirements.txt
python scripts/selftest.py all
```

Compose 启动后也可在管理容器内运行：

```bash
docker compose exec admin python scripts/selftest.py all
```

该脚本的 E2E 部分会自行启动真实的 `auth_dns.app`、`admin_web.app`、`client_resolver.app` 子进程，使用：

- 临时持久卷目录；
- 本机空闲 HTTP/UDP 端口；
- 真实 UDP DNS 查询；
- 真实 HTTP 发布、故障注入和 SIGKILL；
- 进程重启与对账。

本次实现后的实测结果：

```text
SELFTEST SUMMARY: 98 passed, 0 failed
```

覆盖：

- 6 个阶段（单签 4 个 + 双签过渡/撤旧 2 个）的 DNSKEY/A 报文大小和 Ed25519 验签；
- 单签 4×4 与双签 3×3（旧-only/双/新-only DNSKEY × 旧签/双签/新签 A）跨阶段缓存矩阵，两种交叉组合（旧-only DNSKEY × 双签 A、新-only DNSKEY × 双签 A）在试查页真实验签通过，“新-only DNSKEY × 旧签 A”确认为验不过且被时序排除；
- 双签过渡应答实测 561 B、两个 RRSIG 均通过自写验签与 `dns.dnssec.validate`；
- 455/456/560/561 字节限额边界、20 条 A、超限 TC 截断；
- 开练不清缓存：开练前缓存按取到时的原 TTL（30/15）到期，表单新 TTL（如 5/3）不能提前作废；
- `auto` 在期限只够双签时自动选双签、cap=512 时两种都不可行则拒绝且原区不动；
- TTL 到期前命中缓存、到期后才 UDP 重查，DNSKEY 与 A 分别按各自原始时间到期；
- 初始限额/期限无解时保留 `original`；
- “阶段不生效”、“生效后丢回执”两类发布故障；
- SIGKILL 管理进程；
- 管理端停机时权威端继续应答、时钟可推进、缓存按原时刻到期；
- 重启管理端后按权威端实际阶段和首次生效时刻接续；重启后若已来不及按期撤旧，保持当前阶段并报告 hold；
- 重启权威进程后从持久卷恢复阶段和首次生效时刻；
- 已生效阶段不重复计数；
- 单签与双签在延迟导致无法安全撤旧时都保持当前阶段并报告原因。

## 主要 HTTP API

管理端 `:8080`：

- `POST /api/plan/check` / `POST /api/rollover/start`，body 含 `dnskey_ttl,a_ttl,udp_cap,retire_seconds,strategy`，`strategy` 取 `auto|single_sign|double_sign`；start 自动附带客户端缓存快照
- `POST /api/clock/advance`
- `POST /api/reconcile`
- `POST /api/fault`
- `POST /api/probe`
- `POST /api/reset`（唯一会清客户端缓存、回到 `original` 的显式入口）
- `POST /api/admin/abort`
- `GET /api/state`
- `GET /api/anchor`

权威端 `:8081`：

- `GET /state`
- `GET /trust-anchor`
- `GET /sizes`（返回全部 6 个阶段的实测字节数）
- `POST /plan/check`（逐策略返回限额/期限可行性与调度预算）
- `POST /rollover/start`（按策略进入 `prepublished` 或 `ds_transition`）
- `POST /publish`（按计划策略校验相邻阶段跳转）
- `POST /clock/advance`
- `POST /fault`
- `POST /reset`

客户端 `:8082`：

- `POST /api/probe`，body 可传 `{"force":"dnskey|a|both"}`
- `POST /api/clock/advance`
- `GET /api/cache`
- `POST /api/cache/clear`
- `GET /api/anchor`

## 已核对的改动

- Python 模块全部通过 `compileall`。
- `scripts/selftest.py all`：98 项全部通过（真实三进程、真实 UDP、故障注入与进程重启）。
- `docker-compose.yml` 已用 YAML 解析器核对服务和卷结构。
- 管理页与客户端页均通过 Flask test client 渲染检查（含策略下拉与双策略预算表）。
- 额外手工 E2E：管理端首次发布前被 SIGKILL、时钟越过撤旧期限后重启，确认不会发布不安全阶段；开练前缓存以原 TTL 到期、不被表单新 TTL 提前作废；超限时 UDP 兜底置 TC。

## 实测限制 / 缺项

- 当前执行环境没有 Docker CLI/daemon，因此未能在这里实际执行 `docker compose up --build`；已做 Compose YAML 结构校验，并用等价的三个本地真实进程（同一 Dockerfile 入口模块、临时持久卷、真实 UDP/HTTP）完成 E2E。Dockerfile/compose 未改服务形态，构建仍为 `pip install -r requirements.txt` 后拷贝源码。
- 使用 Flask/Werkzeug 开发服务器，适合演练，不是生产级高并发 DNS/HTTP 服务。
- 未实现 TCP/53、EDNS 协商、区域传送、父区 DS 发布或与 BIND/Unbound 的完整互操作认证；报文遵循 DNS/DNSSEC wire 格式并用 dnspython 解析。超限仅置 TC，不实现 TCP 回源。
- RRSIG 有效期设置为约 10 年，以避免演练时钟大幅推进时被 RRSIG 自身过期干扰；本演练的时间约束聚焦 TTL 缓存和撤旧期限。
- 固定 KSK 种子和卷内 ZSK 私钥仅用于演示；生产应使用 HSM/KMS、密钥分片、审计和加密备份。
- “丢回执”是在权威端提交并持久化后通过本机 socket RST 模拟，不是真实物理网络丢包。
- 客户端缓存快照由管理端经 HTTP 带给权威端做调度输入；权威端会按当前演练时钟校验并丢弃过期/不一致条目，使不可信快照只能让等待变长、不能变短。
