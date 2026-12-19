# VFW Linux 防火墙工具设计方案

**适用环境**　Debian、Ubuntu，使用 systemd 的普通 VM 和 Docker VM。  
**交付形式**　GitHub 上的单文件安装脚本，安装后使用 `vfw` 管理。  
**文档状态**　设计与验收说明。安装命令、版本限制和实际参数见 [使用说明](README.md)。

## 1. 方案概览

新开一台 VM 后，管理员选择机器用途。工具识别当前 SSH 来源和端口，先试运行，再从新 SSH 连接确认。以后新增或删除普通白名单，工具负责下发、保存和备份。

| 管理员要做的事 | 工具的行为 |
| --- | --- |
| 首次安装 | 只放行当前 SSH 来源访问实际管理端口，默认拒绝其他入站，允许主动出站 |
| 给业务端口加白名单 | 预检并下发双栈规则，成功后自动保存，无需另执行保存命令 |
| 编辑 JSON | `check` 查看差异，`reload` 应用。未加载的编辑不影响下次开机 |
| 管理 SSH、切换模式或恢复整份配置 | 默认试运行 180 秒，从新 SSH 连接确认。超时恢复原状 |
| 重启 VM 或 Docker | 从最后确认的策略生成规则，重新核验 Docker 入口，跳过已过期授权 |
| 迁移到另一台 VM | 默认只合并业务白名单，保留目标机器的 SSH、模式和出站设置 |

[安装与选型](#install) · [默认策略与 Docker](#policy) · [SSH 防锁](#ssh) · [日常命令](#cli) · [JSON 示例](#json) · [保存与开机恢复](#save) · [备份与迁移](#backup) · [验收清单](#test) · [现有开源工具](#alternatives)

<a id="install"></a>
## 2. 安装与技术选型

### 选择安装参数

| 已下载并校验安装包后，任选一种 | 适用场景 |
| --- | --- |
| `sudo sh ./install.sh --mode vm` | 普通 VM，保护本机，禁止转发 |
| `sudo sh ./install.sh --mode docker` | 已装或准备安装 Docker，保护本机和发布端口，保留容器出站 |
| `sudo sh ./install.sh --mode auto` | 与省略参数相同。检查本机 Docker 服务、配置、网桥和现有规则。判断不唯一时仅展示结果，请管理员选模式 |
| `sudo sh ./install.sh --mode docker --dry-run` | 只列出依赖、SSH 来源、规则差异、受影响端口和冲突，不安装、不改规则 |

附加参数可组合使用。

| 参数 | 行为 |
| --- | --- |
| `--ssh-from 203.0.113.8 --ssh-port 2222` | 云控制台初始化时显式指定管理地址和 VM 本地 SSH 端口。远程安装时校验与当前连接一致 |
| `--rollback 180` | 试运行超时秒数，默认 180。超时恢复原规则 |
| `--ping` | 允许外部发起限速的 IPv4 和 IPv6 Echo Request，默认关闭 |
| `--egress any` | 默认值，允许主动访问公网与内网 |
| `--egress internet` | 限制本机和容器主动外连的目的地址。启用前预览受影响的内网服务和 DNS 例外 |

显式选择 `vm` 但检测到 Docker 转发时，先报告冲突，不直接中断容器网络。普通 VM 后续要装 Docker，可先执行 `sudo vfw mode docker`。切换模式保留已有白名单，重新走试运行流程。

### 为什么先用 iptables-nft

两种模式统一调用 `iptables` 和 `ip6tables`，优先使用发行版提供的 `iptables-nft` 前端。它通过内核的 `nf_tables` 接口工作。原生 `nft` 的 `inet` 表能统一处理双栈，适合纯主机场景。考虑到还要支持默认使用 iptables 的 Docker，首版只维护一套规则生成器，沿用 Docker 的 `DOCKER-USER` 接口。[Ubuntu 的两种接口说明](https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/) · [Docker 防火墙后端](https://docs.docker.com/engine/network/packet-filtering-firewalls/)

### GitHub 交付与自动安装

1. 仓库根目录包含[自包含安装脚本](https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh)。README 提供快速安装和 SHA-256 校验两种方式。仓库只存放示例配置。
2. 安装入口使用 POSIX shell，内含 Python 3 标准库管理程序和 systemd 单元，运行时无需访问 GitHub。检查系统、权限、SSH 会话和现有规则管理器。已启用 UFW、firewalld、其他持久化加载器或存在未知规则时，先列出冲突并停止接管，不清空规则或停用服务。
3. 缺少 `iptables`、`ip6tables` 或配套的 save/restore 工具时，自动通过 apt 安装 [iptables 软件包](https://packages.debian.org/trixie/iptables)。按需补齐 `iproute2`、`python3`。仅缺依赖时更新索引，不做整机升级，不安装 Docker。
4. 核验 IPv4 和 IPv6 工具后端一致、内核能力可用、Docker 后端匹配。现有 legacy、混合后端或 Docker 原生 nft 模式须单独评估，首版不自动切换系统 alternatives，不混用不同后端。缺少必要能力时保留原防火墙并报错。
5. 重复安装保留已确认的策略，不因换了登录地点自动追加 SSH 白名单。升级前备份，失败恢复上一版。安装与更新都不改 sshd 端口、云安全组或 Docker 配置。

<a id="policy"></a>
## 3. 默认策略与 Docker

| 流量 | 普通 VM | Docker VM |
| --- | --- | --- |
| 本机回环、本机主动外连及对应回包 | 允许 | 允许 |
| SSH | 仅管理白名单与实际 SSH 端口 | 相同 |
| 其他本机入站 | 默认 DROP，仅显式放行 | 相同，覆盖宿主机代理监听 |
| 外部转发 | DROP | 只允许已授权的 Docker 发布入口，其他转发默认 DROP |
| 容器主动外连及对应回包 | 不适用 | 交给 Docker 原有策略继续判断 |

- 双栈同时保护。IPv4 登录不会生成 IPv6 的 SSH 放行规则，反之亦然。保留必要 ICMP 错误、IPv6 邻居发现、路由通告和路径 MTU 发现。按实际网卡与配置允许必要的 DHCP 客户端应答。[RFC 4890](https://www.rfc-editor.org/rfc/rfc4890)
- 默认允许主动出站，包含内网、VPC 和云元数据地址。`--egress internet` 将主机 OUTPUT 和容器外连 FORWARD 同时纳入管理，阻止主动连接私网、链路本地、云元数据及其他非公网目的地址。保留已获准入站的应答、回环、必要的网络控制流量和预览中列明的 DNS 解析器。若 VPC 使用公有地址，须补充实际网段才能隔离。这个选项按目标地址过滤，无法判断公网 IP 的实际路由路径。
- 使用[连接跟踪方向](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)识别主动外连的回包。外部发起的业务流量持续匹配来源、协议和端口，避免全局放行所有已建立连接导致撤销白名单失效。关联流量仅保留必要的控制报文。首次启用连接跟踪时不保证强制切断所有历史会话。
- 只操作 `VFW_*` 自有链、必要的跳转和本工具创建的入口。增量加载，不清空整张表，不接管 NAT。恢复时只还原本次改动，避免覆盖期间 Docker 的变化。

### Docker 的特别处理

首版范围是标准 Linux Docker Engine 的 bridge NAT 和默认 iptables 后端。按 VM 对外提供的端口授权。对 `-p 8080:80`，允许的是 VM 的 `8080`，不会连带开放 VM 的 `80`。

- 本机流量经过 `INPUT`。转发流量在 [DOCKER-USER](https://docs.docker.com/engine/network/firewall-iptables/) 入口检查，此时已做目标地址转换，须匹配原始目的地址、原始目的端口、协议、来源和转发方向。只认可发往本机已发布端点的映射，拦截外部直达容器 IP 的流量。
- 白名单命中后返回 Docker 继续判断，不绕过其网络隔离规则。识别受管网桥的出站、回包和内部流量，不把任意网桥当作可信来源。默认不允许外部新建未授权的转发连接。
- 支持先选 Docker 模式再装 Docker。预先设置转发保护和用户链入口，启动顺序安排在 Docker 之前。尚未识别的网桥禁止外部新建连接，按网络事件更新已确认的网桥列表。Docker 启动、重启后核验两栈挂接顺序。未运行时状态显示“等待 Docker”，未验证时显示“保护异常”。新增映射自动受端口策略约束。
- 原生 nft 后端、Swarm、macvlan、[routed 网络](https://docs.docker.com/engine/network/port-publishing/) 等不套用上述模型，识别到不支持的环境时报告具体原因。

<a id="ssh"></a>
## 4. 首次启用和 SSH 防锁

假设管理员从 `203.0.113.8` 连到 VM 的 `2222/tcp`，预览如下。

```text
模式           docker
SSH 管理入口   203.0.113.8/32 → TCP 2222
其他入站       IPv4 / IPv6 默认丢弃
容器发布端口   TCP 8080 → 容器 80，启用后将被拦截
主动出站       允许
试运行         180 秒内需要重新登录确认
```

1. 远程安装时读取 [OpenSSH 的 SSH_CONNECTION](https://man.openbsd.org/ssh.1#SSH_CONNECTION) 第 1、4 个字段，结合当前进程所属 SSH 会话和内核 TCP 套接字验证。即使 sudo 清除了变量，也只接受能唯一关联到当前会话的连接。IPv4 只放行单个 /32，IPv6 只放行单个 /128。缺失或有歧义时停止，不猜 22，不放通所有来源。云控制台没有 SSH 会话时，必须显式传入管理 IP 和端口，并在试运行中通过 SSH 确认。
2. 跳板机、VPN 和 NAT 场景会显示 VM 实际看到的来源。共享出口的其他用户也可能来自同一个 IP，SSH 仍须独立认证。外部端口映射到 VM 时，防火墙使用 VM 上的端口，重新登录沿用原有客户端连接方式。
3. 加独占锁，生成候选策略，备份当前双栈规则和已确认配置。用 [iptables-restore 的测试模式](https://man7.org/linux/man-pages/man8/iptables-restore.8.html) 分别预检两栈。启动独立的 [systemd 回滚定时器](https://man7.org/linux/man-pages/man1/systemd-run.1.html) 并确认就绪后才下发。任何一栈失败即撤销本次变更。双栈分别提交，存在短暂的前后差异。
4. 保留原窗口。另开终端，用原 SSH 参数加 `-S none` 建立新的 TCP 连接，在新窗口执行 `sudo vfw confirm`。验证该连接在下发后建立且符合候选管理规则，拒绝原连接及复用会话确认。
5. 确认与超时回滚使用同一把锁和变更编号。确认后原子保存配置并取消定时器。超时未确认或手动执行 `sudo vfw rollback` 时恢复变更前状态。首次回滚可能恢复原先开放的端口，必须提示。重启只加载已确认版本。

所有能改变 SSH 白名单的操作都使用上述保护，包括手工编辑、导入和历史恢复。更换管理 IP 时先添加新地址，此次确认必须从新来源登录。验证成功后再删旧地址。拒绝删除最后一个永久 SSH 来源。所有地址都失效时，从云控制台使用 `vfw ssh add` 增加新入口，再通过 SSH 验证。

<a id="cli"></a>
## 5. 日常管理

下列命令按用途举例，可以单独使用。新增规则时工具会返回稳定编号，删除前可用 `list` 核对。

```sh
sudo vfw status                                  # 模式、双栈、确认状态、未加载的编辑
sudo vfw list                                    # 编号、来源、端口、备注、到期时间
sudo vfw allow tcp 8080 --from 198.51.100.0/24 --comment "办公网访问容器入口"
sudo vfw allow udp 161 --from 192.0.2.10 --comment "监控服务器"
sudo vfw allow tcp 443 --public both             # 对 IPv4 和 IPv6 公开 HTTPS
sudo vfw allow tcp 5432 --from 192.0.2.20 --ttl 30m
sudo vfw delete R004                             # 按编号撤销业务授权
sudo vfw ssh add 198.51.100.9                    # 需从新来源登录并确认
sudo vfw ssh delete 203.0.113.8                  # 替代入口确认可用后再删除旧地址
sudo vfw doctor                                  # 对比已确认策略、内核规则和 Docker 挂接
```

- 新增规则必须指定 `--from` 或显式 `--public v4|v6|both`。`--from` 接受单个地址或 CIDR，不接受代表全网的 /0。双栈公开会列出 IPv4 与 IPv6 两条授权及各自编号。
- SSH 端口只通过管理入口维护。所有写入途径均拒绝用普通业务规则覆盖管理端口。重复添加相同授权不重复写入，重叠授权提示其范围。删除一条规则后若有其他规则仍允许访问，需要明确显示。
- 授权按 VM 对外端口生效。Docker 模式下，服务被替换或同一端口重新发布后，原有的端口授权仍然有效。
- 临时授权使用[内核时间匹配](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)，写入绝对 UTC 到期时间。缺少时间模块或时钟不可信时拒绝新建临时授权，重启时暂不加载无法验证有效期的临时规则。

<a id="json"></a>
## 6. 配置文件与目录

| 路径 | 用途 |
| --- | --- |
| `/usr/local/sbin/vfw` | 管理程序 |
| `/etc/systemd/system/vfw.service` | 在网络启动前加载已确认策略 |
| `/etc/vfw/policy.json` | 管理员可编辑的完整配置，普通命令提交成功后自动更新 |
| `/var/lib/vfw/last-good.json` | 工具维护的最后确认版本，供开机恢复、备份和默认导出使用 |
| `/etc/vfw/backups/` | 自动备份与手动备份，按稳定编号管理 |
| `/run/vfw/` | 锁、候选策略、试运行编号和本次变更的回滚数据，重启后失效 |

策略、备份和回滚文件由 root 持有，权限为 `0600`，其专用目录为 `0700`。只有 `policy.json` 供手工编辑。运行日志进入 systemd journal，记录操作人、时间、变更编号、结果和失败原因，避免输出整份配置。

### policy.json 示例

下面演示安装确认后又添加了两条白名单的 Docker VM。地址仅用于文档示例，公网 HTTPS 规则特意关闭。新装时 `rules` 默认为空。另附[可单独查看的示例文件](./policy.example.json)。

```json
{
  "schema_version": 1,
  "mode": "docker",
  "default_input": "DROP",
  "default_output": "ACCEPT",
  "egress": "any",
  "allow_ping": false,
  "rollback_seconds": 180,
  "ssh": {
    "port": 2222,
    "allow": [
      "203.0.113.8/32"
    ]
  },
  "rules": [
    {
      "id": "R001",
      "protocol": "tcp",
      "port": 8080,
      "source": "198.51.100.0/24",
      "comment": "办公网访问容器入口",
      "enabled": true,
      "expires_at": null
    },
    {
      "id": "R002",
      "protocol": "udp",
      "port": 161,
      "source": "192.0.2.10/32",
      "comment": "监控服务器",
      "enabled": true,
      "expires_at": null
    },
    {
      "id": "R003",
      "protocol": "tcp",
      "port": 443,
      "source": "0.0.0.0/0",
      "comment": "公网 HTTPS，示例中未启用",
      "enabled": false,
      "expires_at": null
    }
  ]
}
```

- `schema_version` 标识格式版本。拒绝不支持的版本、重复字段、未知字段、越界端口、协议错误、无效网段、重复编号及原始 shell 或 iptables 命令。备注仅作为文本处理。
- `mode` 只保存实际选定的 `vm` 或 `docker`，避免重启后重新猜测。`default_input` 固定为 `DROP`。`egress` 决定出站规则，`any` 对应末尾 `ACCEPT`，`internet` 在明确允许公网及例外后以 `DROP` 结束。`default_output` 必须与所选模式匹配。以上动作均指 vfw 自有链。
- `ssh.allow` 至少有一个永久管理来源。`source` 用单个 CIDR 表示一个地址族。`enabled` 为 false 的规则仅保留在配置中。`expires_at` 为 null 表示永久生效，临时授权使用形如 `2030-01-02T03:04:05Z` 的 UTC 时间。
- 不保存容器 IP、动态网桥、Docker 生成的 NAT 规则、连接状态或计数器。其他程序或管理员直接执行 `iptables` 添加的规则不会被 vfw 自动收录。

<a id="save"></a>
## 7. 自动保存、手工修改与开机恢复

### 7.1 哪一份配置生效

平时 `policy.json` 和 `last-good.json` 的策略内容一致。内核使用下发后的规则。`status` 应能区分下面四种情况。

| 状态 | 当前运行 | 此时重启 |
| --- | --- | --- |
| 已确认 | 已确认的策略 | 加载同一版本，略过已过期规则 |
| 手工编辑未加载 | 继续沿用上次下发的规则 | 仍加载最后确认版本，保留编辑稿 |
| 等待 SSH 确认 | 临时运行候选规则 | 放弃候选规则，加载最后确认版本 |
| 规则与配置不一致 | 以实际内核规则为准，显示异常 | 尝试恢复最后确认版本并复核 |

首次安装在确认前没有历史版本，首次试运行超时或期间重启会回到原有防火墙管理方式。安装程序须说明原系统可能开放端口，只有确认成功后才能报告已持久保护。

### 7.2 所有修改共用一条提交流程

1. **读取和校验。** 获取独占锁，检查是否已有待确认操作。基于最后确认版本构建候选策略。若检测到未加载的手工编辑，暂停其他写入并提示先检查或另存编辑稿。提交前复核文件是否又被编辑，避免覆盖并发修改。
2. **生成差异和备份。** 比较新增、撤销、公开范围和管理入口变化。无变更时不重复创建备份。对 IPv4、IPv6 都做预检，实际修改前备份当前已确认的 JSON，并记录本次涉及的链和跳转。备份或预检失败时保持原规则。
3. **安排回滚。** 首次安装、SSH 或模式变化、出站策略变化、历史恢复及全量导入均须试运行。先启动独立回滚定时器并确认已就绪，否则中止。手改 JSON 和导入文件同样遵守这些检查。
4. **下发并核验。** 用 [iptables-restore 与 ip6tables-restore](https://man7.org/linux/man-pages/man8/iptables-restore.8.html) 的 `--test --noflush` 预检，通过后用 `--noflush` 实际更新自有链和跳转，核验两栈结果。任一栈失败，撤销已做的修改并复核。若回滚本身失败，记录具体失败点并报告保护异常。普通业务规则通过后直接进入第 5 步。试运行需等新 SSH 连接确认，期间仅允许只读查询、确认和回滚。
5. **持久化。** 在各目标文件所在目录写入受限权限的临时文件，同步文件后[原子替换](https://man7.org/linux/man-pages/man2/rename.2.html)并[同步目录](https://man7.org/linux/man-pages/man2/fsync.2.html)。先更新编辑副本，最后提交 `last-good.json`，将其作为版本切换依据。两个文件不能一起原子替换。提交前失败恢复旧规则，保留用户编辑稿。中途断电导致两份内容不一致时，启动只认已确认快照，并提示检查差异。定时器在执行前复核变更编号与提交状态，防止旧任务撤销已确认版本。

`iptables-save` 可用于读取当前规则和保留故障现场。开机不回放整机规则快照，避免覆盖 Docker 和其他程序在此期间建立的规则。

### 7.3 手工编辑

```sh
sudo vi /etc/vfw/policy.json
sudo vfw check                  # 只检查格式、规则、能力及与已确认版本的差异
sudo vfw reload --dry-run       # 预览计划下发的变更
sudo vfw reload                 # 应用编辑稿，必要时进入 SSH 试运行
```

如果配置损坏，`check` 显示出错字段或行号。`reload` 校验失败保留原有规则和编辑稿。放弃编辑时可先将编辑稿另存，再用 `sudo vfw discard` 恢复已确认副本。该命令只处理编辑稿，执行前显示差异并要求确认。试运行期间禁止丢弃编辑稿。

### 7.4 开机与服务重启

- 首次确认后启用 `vfw.service`。在本地文件系统可用后，按 [systemd 的 network-pre.target](https://man7.org/linux/man-pages/man7/systemd.special.7.html) 安排在网络配置及 Docker 启动之前恢复策略。启动过程不依赖 GitHub、SSH 环境变量或外部 API。
- 读取已确认快照，验证格式与有效期，重新生成两栈规则。已安装系统的确认快照缺失或损坏时，不自动回退到可能重新开放已撤销端口的历史备份。运行中保留现有规则。冷启动时尝试加载仅允许回环、必要网络控制报文及主动外连回包的应急策略，阻止其他外部入站和转发，告警并提示从云控制台选择备份恢复。内核能力缺失时不能承诺拦截成功。
- Docker 就绪后核验 `DOCKER-USER` 链与网桥。若 Docker 重启导致入口消失，重新挂接并复核。`systemctl restart vfw` 只恢复已确认策略，手工编辑必须通过 `vfw reload` 提交。

<a id="backup"></a>
## 8. 备份、恢复和迁移

| 命令 | 行为 |
| --- | --- |
| `sudo vfw backup` | 立即备份最后确认的完整策略，返回固定编号和文件路径 |
| `sudo vfw backups` | 列出备份编号、UTC 时间、创建原因、格式版本和规则数量 |
| `sudo vfw restore 3 --dry-run` | 查看恢复编号 3 会新增、删除或扩大哪些授权 |
| `sudo vfw restore 3` | 先备份当前版本，再把编号 3 作为候选策略试运行 |
| `sudo vfw rollback` | 仅撤销当前待确认的试运行，不选择历史版本 |
| `sudo vfw export` | 将已确认的配置导出为独立 JSON 文件，返回路径 |
| `sudo vfw export fw.json` | 写入指定文件，默认仅 root 可读写，拒绝覆盖已有文件 |
| `sudo vfw import fw.json --dry-run` | 只检查兼容性和差异，列出新增、跳过及冲突项 |
| `sudo vfw import fw.json` | 默认只合并业务规则，保留目标机原有规则及所有管理设置 |
| `sudo vfw import fw.json --full` | 校验目标机的 SSH、端口、网络和 Docker 能力，预览整份替换后试运行 |

**备份保留。** 自动备份在实际变更前创建，以编号标识，不依赖列表顺序。建议保留最近 30 份自动备份，手动备份单独保留。只在新版本成功提交后清理超额自动备份。首次安装无旧版 JSON，另用运行时回滚数据保护原规则。导出可能含管理 IP 和内网信息，不提交到公开仓库。

**迁移冲突。** 默认合并时，完全相同的授权跳过，新增规则分配本机编号并列出对应关系。同一协议、端口和来源存在不同期限或启用状态时暂停并列明冲突，禁止静默延长期限。过期规则不恢复。全量导入与历史恢复也要检查本机 SSH 监听、永久管理来源和网络模式，不能把普通规则变成管理端口的旁路。

**恢复示例。** 发现业务端口误开放时，先用 `vfw backups` 定位变更前版本，再执行 `vfw restore 3 --dry-run` 核对范围。如果只有一条误放行规则，直接 `vfw delete R004` 可保留后续其他变更。整份恢复时用新 SSH 连接验证后执行 `vfw confirm`。

<a id="test"></a>
## 9. 验收计划

- 用 Debian 和 Ubuntu 各一台普通 VM、各一台 Docker VM 验证。覆盖缺少 iptables、非 22 端口、跳板、双栈和 sudo 丢失环境变量。
- 从白名单和非白名单两个来源验证 SSH 与业务端口。实测 DNS、HTTPS、IPv6、DHCP 续租及容器出网。
- 验证两种出站策略。限制公网模式下，主机与容器的 DNS 和公网访问正常，私网与元数据地址受限，内网 SSH 白名单的响应仍可返回。
- 验证旧窗口不能确认、断线超时回滚、IPv6 下发失败撤销 IPv4、试运行中重启、确认后重启和定时授权过期。
- 验证 Docker 先装和后装、重启、增加新网桥、动态发布端口、同一容器端口映射到不同宿主机端口。持续检查未授权来源在启动和重载期间也无法访问。
- 发现未知防火墙、规则漂移或不支持的拓扑时，必须给出差异，不能显示“保护正常”。
- 测试手改 JSON 后未加载就重启、非法 JSON、写盘空间不足、并发编辑、确认与超时同时发生、提交中断电。确认快照损坏时不得自动恢复旧授权。
- 测试备份编号稳定、手动备份保留、导出再导入、跨机默认合并、同一来源期限冲突、全量恢复误改 SSH 端口和已过期规则。验证配置、备份和导出权限。
- 检查安装、重载、备份与恢复均未持久化 Docker 动态规则，未改写无关链，手工添加的外部规则不会被错误纳入策略。

<a id="alternatives"></a>
## 10. 现有开源工具与适用场景

| 项目 | 已有能力 | 对本方案的影响 |
| --- | --- | --- |
| [UFW](https://documentation.ubuntu.com/server/how-to/security/firewalls/) | 按来源地址、网段、协议和端口放行 | 普通 VM 只需静态白名单时可直接使用。远程启用前需要先配置管理入口 |
| [ufw-docker](https://github.com/chaifeng/ufw-docker) | 通过 UFW 管理 Docker 转发 | 默认对常见私网来源有放行例外。项目示例中 `8080:80` 按容器端口 80 授权。vfw 要求内网也受控，按发布端口 8080 授权 |
| [FireHOL](https://firehol.org/firehol-manual/firehol/) | `firehol try` 默认在 30 秒内未收到 `commit` 时恢复原规则 | 可借鉴限时回滚。vfw 还需从新建的 SSH 连接确认 |
| [CSF 社区版](https://github.com/Aetherinox/csf-firewall) | [安装程序](https://github.com/Aetherinox/csf-firewall/blob/main/src/auto.generic.pl) 可读取当前 SSH 会话的 IPv4 地址并加入 `csf.allow` | vfw 把授权限定为当前来源到实际 SSH 端口，避免将管理来源自动扩展到其他业务端口 |

**UFW 的默认值。** [Ubuntu 默认未启用 UFW](https://documentation.ubuntu.com/security/security-features/network/firewall/)。根据 [Debian 的 UFW 手册](https://manpages.debian.org/trixie/ufw/ufw.8.en.html)，启用原始配置后，默认拒绝入站和转发，允许出站。预置规则仍允许部分 ICMP（包括 Ping）、DHCP 及 mDNS、UPnP 的特定组播流量。既有的允许规则也会影响实际结果。

**只读核查。** 用 `sudo ufw status verbose` 查看是否启用和当前默认策略，用 `sudo ufw show raw` 查看底层规则。Docker 的端口映射还需单独核验。[Docker 官方文档](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw) 说明，发布到容器的流量可能在进入 UFW 的主机过滤链前就被转发。因此，单凭 UFW 显示入站默认拒绝，无法判断 Docker 发布端口是否可达。
