# VFW

为 Debian 和 Ubuntu 新服务器准备的 IPv4 / IPv6 防火墙。通过 `iptables-nft` 管理普通 VM 和 Docker 主机，安装后可用 `vfw` 或 `VFW`，下文统一用 `vfw`。

**首次启用仅允许当前 SSH 来源访问实际管理端口。** 其他外部主动发起的入站连接默认丢弃，包括 Docker 发布的端口。主机默认可以主动访问公网和内网。VFW 保留回环、外连回包、必要的 ICMP、IPv6 邻居发现和按网卡识别的 DHCP 流量，默认不响应外部 Ping。

[安装](#install) · [确认与回滚](#confirm) · [日常命令](#commands) · [Docker](#docker) · [配置](#config) · [备份与迁移](#backup) · [故障恢复](#recovery)

## 一键安装

**[直接下载 install.sh](https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh)**　·　[下载完整源码 ZIP](https://github.com/Alex60633/VFW/archive/refs/heads/main.zip)　·　[校验后安装](#install)　·　[全部管理命令](#commands)

保留当前 SSH 窗口。以下命令以 root 身份运行。普通用户将管道后的 `bash` 换成 `sudo bash`。快速安装会直接执行 main 分支脚本，若要在提权前核对 SHA-256，请使用下方的校验步骤。

**普通 VM**

```bash
curl -fsSL https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh | bash -s -- --mode vm
```

**Docker 主机**（已装或准备安装 Docker）

```bash
curl -fsSL https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh | bash -s -- --mode docker
```

**只预览**（自动识别模式，不安装依赖、不修改防火墙）

```bash
curl -fsSL https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh | bash -s -- --mode auto --dry-run
```

**首次试运行必须确认。** 看到试运行提示后，在另一窗口用原参数加 `ssh -S none` 重新连接，在新连接执行以下命令。默认 180 秒不确认会恢复原规则。

```bash
vfw confirm
vfw status
```

<a id="install"></a>
## 下载与安装

适用于使用 systemd 的 Debian / Ubuntu 宿主机或 VM。需要 OpenSSH、Python 3.9 及以上、可用的 IPv4 和 IPv6 iptables-nft 后端。在宿主机上执行，容器内不支持。以下管理命令使用 `sudo`，root 用户可直接执行。

> **远程安装前保留当前 SSH 窗口，并准备好第二个终端。** 首次安装会立即开始试运行，现有 Web 服务和容器端口也受影响。建议先确认能访问云厂商控制台，特别是使用动态公网 IP 或跳板机时。

### 1. 选择模式并校验脚本

复制整段执行。普通 VM 保留 `set -- --mode vm`，Docker 主机改为 `set -- --mode docker`。如果想先查看变更，在这一行末尾加 `--dry-run`，检查后去掉它再执行整段。

```sh
(
  set -eu
  umask 077
  set -- --mode vm

  work=$(mktemp -d /tmp/vfw.XXXXXXXXXX)
  trap 'rm -f -- "$work/install.sh"; rmdir -- "$work"' 0
  curl -fsSL --proto '=https' --proto-redir '=https' \
    https://raw.githubusercontent.com/Alex60633/VFW/main/install.sh \
    -o "$work/install.sh"
  printf '%s  %s\n' 'b06dd01182c1d5bdc418f08924f0b42af3516fb8d0209e0ba32e66c4cb8b0144' "$work/install.sh" | sha256sum -c -
  if [ "$(id -u)" -eq 0 ]; then
    sh "$work/install.sh" "$@"
  else
    sudo sh "$work/install.sh" "$@"
  fi
)
```

下载示例需要 `curl` 和 `sha256sum`。若校验失败，请核对脚本与 README 是否来自同一版本。安装器按需通过 apt 补齐 `iptables`、`nftables`、`iproute2` 和 `python3`。`nft` 用于检查现有规则，VFW 通过 `iptables` 和 `ip6tables` 下发策略。安装器不自动安装 Docker、切换 alternatives、停用既有防火墙或修改 SSH 服务配置。

### 2. 安装参数

已经下载并校验 `install.sh` 时，可在脚本所在目录使用下列命令。各行是独立示例。文中使用的 IP、域名、用户名、端口和编号均需按实际环境替换。

```sh
sh ./install.sh --help
sudo sh ./install.sh --mode auto --dry-run
sudo sh ./install.sh --mode vm --rollback 300
sudo sh ./install.sh --mode docker --ping
sudo sh ./install.sh --mode vm --egress internet --dry-run
sudo sh ./install.sh --mode vm --ssh-from 203.0.113.8 --ssh-port 2222
```

| 参数 | 说明 |
| --- | --- |
| `--mode auto` | 默认。自动识别 Docker。检测到已安装但状态不明确时，需要显式指定模式 |
| `--mode vm` | 普通主机，阻止转发。检测到正在使用的 Docker 网络时拒绝接管 |
| `--mode docker` | 已装或准备安装 Docker 的主机，按宿主机发布端口管理 |
| `--ssh-from IP` | 单个管理来源 IPv4 或 IPv6。控制台安装时须与 `--ssh-port` 同时给出 |
| `--ssh-port PORT` | VM 上实际监听的 SSH TCP 端口，范围 1–65535。通过 SSH 安装时手填值须与会话一致 |
| `--rollback SECONDS` | 试运行确认期限，默认 180 秒，可选 30–3600 秒 |
| `--egress any` | 默认。允许主动访问公网、内网及云元数据地址 |
| `--egress internet` | 按目标 IP 限制主机和容器外连，过滤常见私网和特殊地址，保留系统 DNS 等例外 |
| `--ping` | 允许限速的外部 Ping |
| `--dry-run` | 只做预检。缺少依赖时仅列出软件包，此时还没有完成内核规则预检 |
| `--help` | 显示安装帮助 |

`internet` 模式可能影响内网数据库、NAT64、云初始化和监控。使用公网地址的内网也可能仍可达。先检查预览中的 DNS 例外，并从业务侧验证所需连接。

<a id="confirm"></a>
## 在新 SSH 连接中确认

1. 等原窗口出现试运行提示。VFW 根据当前 OpenSSH 会话和内核 TCP 套接字核验管理来源及本地端口。通过跳板机、VPN 或 NAT 时，授权的是 VM 看到的来源地址。共享出口的其他用户也可能来自同一 IP，SSH 认证仍然必要。
2. **在客户端另开一个终端**，沿用原来可登录的参数并加 `-S none` 禁用连接复用。若网关映射了端口，客户端继续用外部端口。

   ```sh
   ssh -S none -p 2222 admin@vm.example.com
   ```

3. 在新登录的服务器终端里确认，并检查策略。

   ```sh
   sudo vfw confirm
   sudo vfw status
   sudo vfw doctor
   ```

原会话、复用的 SSH 连接和本地控制台均不能确认。第一次安装、变更 SSH 来源或端口、切换模式、调整出站策略、恢复备份和全量导入都需要新连接确认。新增管理地址时须从新增来源登录。

不想保留试运行时，用仍可操作的窗口执行 `sudo vfw rollback`。超时未确认由独立 systemd 定时器自动回滚。首次回滚会恢复原系统规则，此前开放的端口可能重新可达。`rollback` 只撤销待确认的变更，已经保存的策略通过 `restore` 恢复。

<a id="commands"></a>
## 日常管理

### 查看状态与帮助

```sh
vfw --help                 # 全部命令
vfw --version              # 当前版本
vfw allow --help           # 每个子命令都可加 -h 或 --help
sudo vfw status            # 模式、管理入口、双栈规则核验、试运行剩余时间
sudo vfw list              # 业务规则编号、来源、协议、端口、状态、到期时间和备注
sudo vfw doctor            # 进一步检查防火墙冲突、监听端口、网卡和 Docker 映射
```

`status` 和 `doctor` 检查本机策略。实际可达性还取决于服务是否监听、上游防火墙和云安全组。试运行期间可以查询状态，完成确认或回滚后再做其他修改。

### 添加或删除业务白名单

普通业务规则下发并核验成功后自动保存。支持 `--dry-run` 的命令可先预览影响。

```sh
sudo vfw allow tcp 8080 --from 198.51.100.0/24 --dry-run
sudo vfw allow tcp 8080 --from 198.51.100.0/24 --comment "办公网"
sudo vfw allow udp 161 --from 192.0.2.10 --comment "监控服务器"
sudo vfw allow tcp 5432 --from 2001:db8::8 --ttl 30m
sudo vfw allow tcp 443 --public both
sudo vfw list
sudo vfw delete R004 --dry-run
sudo vfw delete R004
```

| `vfw allow` 参数 | 说明 |
| --- | --- |
| `tcp` 或 `udp`，后接端口 | 每次指定一个端口，范围 1–65535。管理 TCP 端口由 `vfw ssh` 维护 |
| `--from IP/CIDR` | 指定单个地址或边界对齐的网段，如 `198.51.100.0/24`。不接受 `/0` |
| `--public v4`、`--public v6`、`--public both` | 显式向相应地址族的全部来源开放。与 `--from` 必选其一 |
| `--ttl DURATION` | 正整数加 `s`、`m`、`h`、`d` 或 `w`，例如 `30m`、`6h`、`2d`。省略则永久有效 |
| `--comment TEXT` | 可选的单行备注。包含空格时加引号 |
| `--dry-run` | 预览差异和预检结果，不下发或保存 |

`--public both` 产生两个规则编号。撤销双栈授权时分别删除，并检查是否还有其他重叠授权。重复添加相同授权会跳过。相同协议、端口和来源若已有不同期限或启用状态，需先处理冲突。

临时规则使用 UTC 绝对到期时间，重启、备份恢复和导入均不延长。需要系统时钟同步和内核 `xt_time` 支持，到期时间最晚为 `2038-01-19T03:14:07Z`。时钟未同步时，启动恢复会暂缓加载临时规则，含启用中临时规则的变更也可能无法提交。

### 更换 SSH 管理地址

先添加，验证后再删除。用下列命令预览并添加新管理 IP。

```sh
sudo vfw ssh add 198.51.100.9 --dry-run
sudo vfw ssh add 198.51.100.9
```

从新 IP 建立独立 SSH 连接，执行 `sudo vfw confirm`。保持新地址可用，再从新地址执行下列命令移除旧地址。

```sh
sudo vfw ssh delete 203.0.113.8 --dry-run
sudo vfw ssh delete 203.0.113.8
```

删除后还要重新登录确认。SSH 白名单只接受单个 IP，不能删除最后一个永久来源。需要改 SSH 端口时，先确保新端口实际监听且上游允许访问，再通过下文的 JSON 工作流程修改 `ssh.port`。VFW 不会代为修改 sshd。

<a id="docker"></a>
## Docker 与模式切换

普通 VM 以后准备运行 Docker，可先切换模式，另开 SSH 连接确认后再安装 Docker。Docker 尚未运行时会显示“等待 Docker”。

```sh
sudo vfw mode docker --dry-run
sudo vfw mode docker
```

回到普通模式使用 `sudo vfw mode vm --dry-run` 和 `sudo vfw mode vm`。如果仍有 Docker 网络或转发规则，先核对实际用途并解决冲突。`auto` 仅用于初始化。

**示例**　容器通过 `-p 8080:80` 发布时，以下授权允许指定地址访问宿主机的 TCP 8080。

```sh
sudo vfw allow tcp 8080 --from 192.0.2.25 --comment "容器管理页"
sudo vfw doctor
```

- VFW 通过 `INPUT` 保护本机监听，通过 `DOCKER-USER` 和连接跟踪匹配发布前的目的地址与端口。允许后仍由 Docker 检查网络隔离和端口映射。
- 授权跟随主机入口。同一协议和端口上的本机服务、其他绑定地址及以后重新发布到该端口的容器也可能使用这条授权。撤下服务后请及时删除无用规则。
- 支持本地 Docker Engine、标准 bridge NAT 和 Docker 的 iptables 后端。Docker 原生 nftables 后端、关闭 Docker iptables、直连路由、Swarm、macvlan 和 routed 网络不在支持范围内。容器之间的网络隔离仍由 Docker 管理。

<a id="config"></a>
## 配置文件、手改与开机恢复

| 路径 | 作用 |
| --- | --- |
| `/usr/local/sbin/vfw` | 主程序，`/usr/local/sbin/VFW` 为同一入口的符号链接 |
| `/etc/vfw/policy.json` | 可手动编辑的完整策略 |
| `/var/lib/vfw/last-good.json` | 最后确认的快照，开机恢复及导出使用 |
| `/etc/vfw/backups/` | 带编号的自动和手动备份 |
| `/run/vfw/` | 本次启动期间的锁、待确认变更和回滚数据 |

参见 [JSON 配置示例](./policy.example.json)。示例只展示字段，直接覆盖会改变管理地址。手改前可以先做备份。

```sh
sudo vfw backup
sudo vi /etc/vfw/policy.json
sudo vfw check
sudo vfw reload --dry-run
sudo vfw reload
```

- `check` 校验编辑稿并显示与确认版本的差异，`reload` 应用编辑稿。`enabled` 控制业务规则是否启用，`expires_at` 为 `null` 或 UTC 时间，例如 `2030-01-02T03:04:05Z`。
- `default_input` 固定为 `DROP`。`egress` 为 `any` 时 `default_output` 须为 `ACCEPT`，为 `internet` 时须为 `DROP`。可通过 `allow_ping` 和 `rollback_seconds` 调整 Ping 和试运行期限。
- `sudo vfw discard` 显示差异并询问是否放弃编辑。`sudo vfw discard --yes` 直接用已确认版本覆盖编辑稿。未加载的编辑会阻止其他策略写入，重启也不会自动提交。
- 在仓库目录可执行 `vfw preview ./policy.example.json` 离线校验并生成规则示例，无需 root。实际网卡、DNS、DHCP 和 Docker 映射仅在目标主机上检测。

`vfw.service` 在开机时恢复已确认策略。`vfw-refresh.timer` 定期核验规则，`vfw-docker.service` 监听容器及网络变化。VFW 保存自身策略，按当前环境重建规则。手动执行 `iptables` 添加的规则不会自动写入 JSON。请避免让其他防火墙管理器同时维护这些入口。

<a id="backup"></a>
## 备份、恢复和跨机迁移

```sh
sudo vfw backup                 # 备份最后确认的策略，返回编号和路径
sudo vfw backups                # 列出备份时间、原因、模式和规则数
sudo vfw restore 3 --dry-run    # 预览恢复编号 3 的差异
sudo vfw restore 3              # 整份策略试运行，需要新 SSH 连接确认
```

修改已有策略前自动备份，保留最近 30 份自动备份。手动备份单独保留。恢复前确认备份里的管理地址和端口仍可用。

```sh
# 在源机器上选择一种导出方式
sudo vfw export                 # 当前目录，自动生成带 UTC 时间戳的文件名
sudo vfw export ./fw.json       # 自定文件名，拒绝覆盖已有文件

# 安全传输到已初始化的目标机后执行
sudo vfw import ./fw.json --dry-run
sudo vfw import ./fw.json
```

默认导入只合并业务规则，保留目标机的 SSH、模式、出站设置及原有授权。新规则分配本机编号，已过期或重复的授权跳过。**整份替换**使用 `sudo vfw import ./fw.json --full --dry-run` 预览，确认范围后执行 `sudo vfw import ./fw.json --full`，再从新 SSH 连接确认。导出文件包含管理来源和内网信息，请妥善保管。

### 升级

重新下载、校验并执行安装脚本。安装器在依赖检查后调用 `vfw init`。已有确认版本时保留当前配置，不会因换了登录 IP 或重新指定参数自动改变策略。`sudo vfw init --dry-run` 可用当前版本预检，`sudo vfw init` 重新部署本机版本的程序和服务。更新到新版本需要重新下载安装脚本。

<a id="recovery"></a>
## 故障恢复

| 现象 | 处理方法 |
| --- | --- |
| 无法识别当前 SSH 连接 | 用直接登录的 OpenSSH 会话重试。控制台安装时显式指定单个 `--ssh-from` 和 `--ssh-port` |
| 试运行后无法重新登录 | 用旧窗口或云控制台执行 `sudo vfw rollback`，也可等待超时。检查来源、端口映射和云安全组 |
| 已确认后管理 IP 改变，所有旧地址均不可用 | 从云控制台执行 `sudo vfw ssh add 新IP`，再从新来源通过 SSH 登录并确认 |
| 编辑稿校验失败 | 修正 `policy.json` 再执行 `sudo vfw check`，或用 `sudo vfw discard` 恢复确认版本 |
| 冷启动时确认快照损坏或丢失 | VFW 尝试启用应急保护，可能阻止 SSH。通过云控制台运行 `sudo vfw backups`，选择有效编号预检并恢复，再通过新 SSH 连接确认 |
| 报告已有规则或后端冲突 | 先检查 UFW、firewalld、nftables、netfilter-persistent、Docker 后端及原有自定义链。不要直接清空整张表 |

查看本机状态和日志时可使用下列命令。

```sh
sudo vfw doctor
sudo iptables -V
sudo ip6tables -V
sudo systemctl status vfw.service vfw-refresh.timer
sudo journalctl -b -u vfw.service -u vfw-refresh.service -u vfw-docker.service
sudo journalctl -b -t vfw
```

## 源码与测试

[设计说明](./DESIGN.md) · [构建步骤与测试范围](./TESTING.md) · [安装脚本 SHA-256](./SHA256SUMS)
