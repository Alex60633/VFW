# VFW 测试与构建

## 本地复核

在仓库根目录使用 Python 3.9 或更新版本。以下步骤不需要管理员权限，也不会修改运行中的防火墙。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/build.py
python3 -I dist/vfw preview policy.example.json
sh -n dist/install.sh
cmp dist/install.sh install.sh
sha256sum -c SHA256SUMS
```

构建程序将入口和 `vfwlib` 打包成 `dist/vfw`，再将程序及其摘要嵌入 `dist/install.sh`。发布时将生成的安装器复制到仓库根目录，更新根目录的校验文件和 README 中的 SHA-256，并核对两次构建的结果一致。Git 工作区需使用 LF 换行。

## 0.1.0 开发验证记录

开发期间使用临时 QEMU 虚拟机，测试前保留本机控制台。以下为不同开发构建上的验证范围，并非每个组合都在同一份构建上重跑。

| 场景 | 验证内容 |
| --- | --- |
| Debian 12，iptables-nft 1.8.9 | sudo 后识别当前 SSH 来源和端口，拒绝原连接确认，接受新连接。模拟管理员没有确认，计时到期后恢复旧白名单 |
| Debian 12，Docker Engine 20.10.24 | 先选 Docker 模式再装 Docker。标准网桥发布 8080 到容器 80，外部请求默认超时，给宿主机 8080 添加单地址白名单后返回 HTTP 200，撤销后再次超时。容器 DNS、Docker 重启、整机重启后核验通过 |
| Ubuntu 24.04，iptables-nft 1.8.10 | 默认关闭的 UFW 未误报冲突。测试限制主动外连、显式允许 Ping、主机重启后加载、从管道安装和新 SSH 连接确认、双栈公开 443、历史备份恢复预检 |
| 单元测试 | 策略与输入检查、IPv4/IPv6 规则、SSH 会话验证、持久化失败、回滚与配置迁移 |

只核验了 IPv6 规则下发和相关逻辑，未从公网 IPv6 主机执行端到端连通性测试。不同云平台的 DHCP、元数据、NAT、跳板机及 Docker 版本需要在对应的环境单独验证。

## 在一次性 VM 上复测

1. 准备云控制台和两个独立的 SSH 客户端来源。在安装前记录已有防火墙及其暴露端口。
2. 运行安装器的 `--dry-run`，核对模式、当前 SSH 的来源和本机端口。按 README 安装，检查旧窗口不能确认。首次测试故意不确认并检查是否按时恢复。
3. 再次安装。用独立新连接确认后，分别从允许和未允许的来源测试 SSH、TCP、UDP、IPv6 以及临时白名单到期。
4. Docker 主机测试同一容器端口发布到多个宿主机端口的情况。只授权其中一个入口，重启 Docker 和主机复测，撤销规则后重新连接。
5. 按 README 验证备份、导出、导入、无效 JSON 和回滚。切勿用真实业务服务器进行故障注入。
