# pto-auth-proxy

面向共享 Linux 服务器的认证出口代理。它在本机提供 SOCKS5 和 HTTP CONNECT
入口，使用每位用户自己的 PAM `authd` 鉴权，并通过域名白名单限制外部访问。

## ⚠️ 重要启动要求

Auth Proxy 主进程必须以配置中的 `PTO_AUTH_PROXY_OWNER` 用户运行（默认
`pypto`），不能以 root 或其他普通用户运行。否则主进程无法通过用户 `authd` 的
身份检查，其他用户的认证会失败。授权访问代理的用户组是 `proxyusers`；它与主进程
运行用户是两个不同概念。

推荐通过 systemd 启动：

```bash
sudo systemctl start pto-auth-proxy
```

需要前台诊断时，必须显式切换为代理用户：

```bash
sudo -u pypto pto-auth-proxy validate
sudo -u pypto pto-auth-proxy run
```

以下启动方式会被拒绝，并输出所需用户及修复命令：

```bash
pto-auth-proxy run
sudo pto-auth-proxy run
```

检查现有进程时，用户列应显示 `pypto`：

```bash
ps -o user,group,pid,args -C python3 | grep auth_proxy.py
```

公开命令为 `pto-auth-proxy`，正式安装遵循 `pypto-tools` 布局：

```text
/home/pypto-tools/pto-auth-proxy/
├── app/       # 可升级程序
├── config/    # 管理员配置和白名单，升级不覆盖
├── state/     # 统计、告警和报告
├── logs/      # 服务日志
└── tmp/       # 临时空间
```

## 数据链路

```text
应用
 ├── HTTP CONNECT 127.0.0.1:20809
 └── SOCKS5      127.0.0.1:20808
                       │
                 pto-auth-proxy
          用户组检查 / 白名单 / 审计
                 ┌─────┴──────────────┐
                 │ 认证旁路            │ 放行后的业务流量
                 ▼                     ▼
 /run/pto-auth-proxy/<uid>/   配置的本机 SOCKS5 上游
          authd.sock
                 │             （mihomo / SSH 隧道等）
          用户自己的 authd              │
                 │                      ▼
              PAM 验证          后端代理 → Internet
```

共享代理以非 root 用户（默认 `pypto`）运行。每个用户的 `authd` 只服务自己的身份：
首次接入通过 PAM 验证 Linux 密码并签发独立代理令牌，后续连接验证令牌；旧密码凭据
仍保持兼容。socket 所有者和 `SO_PEERCRED` 用于校验调用方身份。

`20808/20809` 是认证、白名单和审计入口，并不直接提供公网出口。放行的连接
通过标准 SOCKS5 协议转发给配置的上游，不依赖 xray、mihomo 或隧道的具体实现。
后端只需提供无需额外认证的 SOCKS5 接口；mihomo 的 mixed-port 也支持此协议。

管理员必须在 `config/auth-proxy.env` 中显式填写 `PTO_AUTH_PROXY_UPSTREAM_PORT`，
没有默认端口，也不会扫描端口或回退到历史值。`PTO_AUTH_PROXY_UPSTREAM_HOST` 默认
为 `127.0.0.1`。例如目标主机 mihomo 实际监听 7895 时：

```bash
PTO_AUTH_PROXY_UPSTREAM_HOST=127.0.0.1
PTO_AUTH_PROXY_UPSTREAM_PORT=7895
PTO_AUTH_PROXY_GUARD_PORTS=
```

`PTO_AUTH_PROXY_GUARD_PORTS` 留空或省略时只保护实际上游端口；需要额外保护端口时
填写逗号分隔列表，且必须包含上游端口，否则 `validate` 和守卫启动都会拒绝。
历史部署的 4780/4781 是 SSH RemoteForward 方案的主机配置，不是协议要求。
迁移旧配置时应同时清理残留的守卫列表，不能只改 `UPSTREAM_PORT`。

后端服务及 SSH 隧道由各自的 systemd/autossh 等负责启动与重连，本工具不创建它们。
上游不可用时，认证仍可能成功，但业务请求会返回 `UPSTREAM-DEAD` 或 `502 Bad Gateway`。

`pto-auth-proxy-egress-guard.service` 使用 IPv4/IPv6 `iptables owner` 规则保护
配置项 `PTO_AUTH_PROXY_GUARD_PORTS` 指定的回环上游端口（默认跟随上游端口）：只有
代理服务账号（默认 `pypto`）能够直接连接这些端口。普通用户
必须通过认证入口 `20808/20809`，即使属于 `proxyusers` 组也不能绕过认证直连上游。
守卫服务独立于主代理运行，启动或重载规则不需要重启主代理。它每30秒检查一次规则，
发现规则被其他服务清空或覆盖时自动恢复；主代理也要求守卫成功启动后才会启动。

## 启动与重启行为

- 共享入口、出口守卫和 `pto-auth-proxy-authd-members.service` 安装并 enable 后会随
  服务器启动。
- 成员启动服务会在每次开机时枚举 `proxyusers`，通过系统级模板为每位成员启动其
  `authd`，并创建用户独占、代理组只读穿越的 `/run/pto-auth-proxy/<uid>/` 目录。
  用户不需要逐个 enable 实例，也不依赖登录会话或 linger。旧版手工实例仍兼容
  `/tmp/authproxy-<user>.sock`。
- `pto-auth-proxy join` 会优先复用已启用或运行中的 systemd 实例，并只清理旧版的
  per-home watchdog，不会启动第二个 authd；因此用户仍可安全地手动执行 `join`。
- 当前尚无 systemd 实例时，`join` 保留 `setsid + nohup` watchdog 作为首次接入的
  兼容回退；下次服务器启动会自动切换为系统级实例，之后不需要重新 `join`。
- 每次新连接都会检查当前组权限。开机启动列表在下次启动时更新。配置了个人控制
  权限时，新增成员可用 `refresh` 恢复本人的认证服务，无需重启共享代理。

## GitHub 支持范围

默认白名单支持 GitHub 仓库网页、API、raw 内容、release/LFS 常用资源和 HTTPS
Git 操作：

- `github.com`、`*.github.com`
- `githubusercontent.com`、`*.githubusercontent.com`
- `githubassets.com`、`*.githubassets.com`
- `codeload.github.com`

`ghcr.io`、`github.io` 和 `github.dev` 不属于核心仓库访问，默认不开放。需要时应
单独评审并加入管理员维护的 `config/whitelist.txt`。

端到端测试会实际读取 GitHub 仓库网页、仓库 API 和 raw README，而不只
检查端口或 HTTP 状态码。

## 源码检查

以下命令不监听端口、不改系统状态：

```bash
./tests/run.sh
./bin/pto-auth-proxy validate
```

真实端到端测试需要本机代理服务。它会复用有效令牌，发现个人配置过期时会自动刷新。只读诊断请用 `status`。

```bash
./bin/pto-auth-proxy test
```

## 安装边界

安装、配置和生效严格分离。安装器默认只复制 `app/`，不会创建配置、安装 service
或启停现有代理：

```bash
sudo ./scripts/install.sh
```

需要让代理组成员自行恢复认证服务时，由管理员一次性执行
`sudo ./scripts/install.sh --install-service --install-user-controls`。该选项仅授权
`restart` 本人的 systemd 认证实例，不包含其他用户、主代理和出口守卫。已有服务
模板时可单独指定 `--install-user-controls`。安装不会启动或重启服务，自动更新不会添加授权。

首次创建非敏感配置和白名单：

```bash
sudo ./scripts/install.sh --init-config
```

显式安装共享代理、成员启动器和每用户 authd 模板，但仍不 enable/start/restart：

```bash
sudo ./scripts/install.sh --install-service
```

安装全部 unit 并设置开机自启动（不会立即启动或重启任何服务）：

```bash
sudo ./scripts/install.sh --init-config --enable-service
```

更新检查器与代理服务相互独立。制作镜像或预装文件时，可以只安装 unit 而不启动
轮询：

```bash
sudo ./scripts/install.sh --install-updater
```

生产服务器完成接入时应启用 timer，让主仓状态检查持续运行；这只启用轮询，并不等于
允许部署某个 commit，也不会重启代理：

```bash
sudo ./scripts/install.sh --enable-updater
```

首次生成的配置将上游端口留空，必须先按实际后端填写。首次上线前先校验配置；确认生产端口未被其他进程占用后，再显式启动：

```bash
sudo -u pypto pto-auth-proxy validate
sudo systemctl start pto-auth-proxy
```

管理员应以配置的代理用户运行 `pto-auth-proxy validate`，再使用影子端口验证。
`validate` 会拒绝错误的运行用户。停止旧服务、绑定
生产端口和 start/restart 均属于单独的上线操作，不由安装器执行。只有显式传入
`--enable-service` 时，安装器才会 enable 主代理、出口守卫和成员 authd 启动器。

## 配置

正式配置位于：

```text
/home/pypto-tools/pto-auth-proxy/config/auth-proxy.env
/home/pypto-tools/pto-auth-proxy/config/whitelist.txt
```

配置示例见 `config/auth-proxy.env.example`。不得将密码、token、私钥或
`~/.proxy-secret*` 写入工具配置或 Git。

常用只读命令：

```bash
pto-auth-proxy validate
pto-auth-proxy traffic 30
pto-auth-proxy traffic 30 --json
pto-auth-proxy report today
pto-auth-proxy status
```

修改白名单后可向运行进程发送 `SIGHUP` 热加载；这属于生产配置变更，应由管理员
明确执行。

## 用户接入

管理员将用户加入配置的代理组后，用户可显式运行：

```bash
pto-auth-proxy join
```

如果管理员已启用该用户的 systemd 实例，`join` 会复用它并进行交互式验证；否则会
安装并重启兼容 watchdog。因此该命令不是只读操作，但在两种模式间不会创建互相抢占
socket 的重复 daemon。`join` 只要求输入一次密码：PAM 验证成功后，支持令牌复用的 authd
会保留仍为当前令牌的本地凭据；首次接入或本地凭据丢失、失效时才会签发新令牌。
凭据和环境文件权限为 `0600`，并幂等地接入 `.bashrc` 或 `.zshrc`。新版 authd 只
保存令牌摘要，Linux 密码不会作为长期代理凭据落盘。用户不需要
手动复制代理变量；新终端会将 HTTP/HTTPS 流量指向认证入口 `20809`，并将
`ALL_PROXY/all_proxy` 指向认证 SOCKS5 入口 `20808`。已经运行的 VS Code/Codex
在重复接入并复用原有凭据时可继续使用。如果重新签发了令牌，已加载旧环境的工具需要
从新终端启动，或重新加载 VS Code。

密码只允许用户在本机交互式终端中输入，不应发送给 AI、写入聊天、命令参数、仓库或
共享日志。shell rc 只包含对环境文件的引用，不包含代理凭据。令牌轮换时旧令牌有
10 分钟宽限，避免正在运行的工具突然断线。

### 刷新当前用户的代理

运行 `pto-auth-proxy refresh` 即可检查本人组权限、恢复丢失或权限过期的认证套接字、
复用当前令牌并更新终端和应用。命令不授予新的组权限，不解除注销或停用。
旧密码和失效令牌不会被反复提交。需要重新绑定时，交互式终端会先询问是否执行
`join`。非交互环境返回失败并提示下一步。

- 已运行的应用在下次连接时使用最新组权限。已有 TCP 连接继续运行。
- 加载了新版钩子的 Bash 和 Zsh 会自动读取新配置。执行命令的终端立即更新，
  其他终端在下一次显示提示符时更新。升级前打开的终端可重新打开或按提示加载一次 `env.sh`。
- 命令在本机比较当前用户进程的代理变量，只处理指向本人本地代理的旧值。
  对用户 systemd 的 `app.slice` 下可独立重启的服务，先确认主进程身份，
  通过私有的临时环境文件传入更新值，再执行 `try-restart` 并核对新主进程。
  临时覆盖只作用于这次启动。应用自身写死的代理地址需要在应用中修正。
- 命令不会终止调用它的应用、SSH 会话或独立运行的普通进程。
  无法自动更新的进程会显示名称和 PID，需从新环境重新打开或重载窗口。
  其他用户和外部代理配置不受影响。

`pto-auth-proxy test` 发现本人的认证服务或代理配置失效时，先提示，再自动刷新和复测一次。
即使代理测试成功，也检查是否有应用还使用旧配置。单纯的上游超时、远端限流或
白名单拒绝不会触发应用重启。

日常自检只需运行 `pto-auth-proxy status`。它会用一行结果检查组成员、authd、凭据、
`20809` 认证链路、守卫服务以及配置上游的直连隔离，并输出 `upstream=主机:端口`，不会打印凭据。
该地址来自本地配置；改配置后还需重启主代理才能生效，排查时应核对最近启动日志中的 `upstream`。主代理对客户
端握手、上游连接、上游握手、半关闭收尾和关闭阶段均设有本机超时；上游异常时会快速失败并回收
双向转发任务，不会长期积累挂起连接。

不再使用代理时，当前用户可执行：

```bash
pto-auth-proxy leave
```

`leave` 会立即写入持久禁用标记、撤销当前及宽限期内的旧 token、删除生成的
凭据和环境文件、移除 `.bashrc`/`.zshrc` 中由本工具管理的加载块，并停止旧版
per-home watchdog。systemd 管理的 authd 可以继续运行，但会拒绝该用户后续的
token 和 Linux 密码认证；再次执行 `join` 并通过 PAM 验证后会清除禁用标记。
已经建立的 TCP 连接不会被强制中断，当前 shell 和已经运行的应用也不会被子进程
修改；打开新终端或自行 Reload Window 后不再继承代理变量。

`leave` 是用户侧注销，不会修改系统组。管理员要彻底回收不用账户的授权，还应将该
用户移出 `proxyusers`，并停止相应的 `pto-auth-proxy-authd@<user>.service`；主代理
会在新的连接上重新读取组成员关系并拒绝已移除用户。

## 主仓控制更新

更新检查与更新部署是两个不同状态：生产服务器上的 timer 持续轮询主仓，主仓
`update/rollout.json` 再决定是否允许部署以及部署哪个 commit。timer 启用本身不会
部署代码；只有 `enabled=true` 且 `target` 是完整 commit ID 时才会进入候选验证。

| `enabled` | `target` | 含义 |
| --- | --- | --- |
| `false` | 任意值 | 暂停部署；仍可保留 timer 进行主仓状态检查 |
| `true` | 空字符串 | 已允许部署但尚未选择版本（armed but idle）；正常退出，不测试、不安装 |
| `true` | 完整 commit ID | 验证并暂存该精确版本；不会自动选择分支 HEAD |

日常待命时采用第二种状态：部署能力已打开，但 `target` 为空，所以不会发生更新。填写
目标时必须同时把 `sequence` 设置为比上次成功暂存更大的正整数。序号倒退或被不同
commit 重复使用会被拒绝；回退到旧 commit 还必须显式设置
`allow_rollback: true`。

推荐发布顺序：

1. 将完整代码、安装器和测试合入 `main`。每次准备部署时，重新抓取
   `pypto-tools/pto-auth-proxy` 主仓的最新 `main`，记录完整提交 ID，
   在该版本运行 `bash tests/run.sh`。发布前复核主线，若代码有更新则重新选取和验证。
2. 确认目标提交包含可在 updater 沙箱中运行的幂等安装逻辑；全局入口已经指向正确
   位置时不得重复改写 `/usr/local/bin`。
3. 再提交一个只修改 `update/rollout.json` 的控制提交，把 `target` 指向第一步并递增
   `sequence`。控制提交本身不是部署目标。
4. 观察更新服务日志与 `pending-activation` 标记。完成或暂不发布下一版时，可清空
   `target` 保持待命；需要紧急停止部署能力时，将 `enabled` 改为 `false`。

timer 每天北京时间 03:37 检查一次，并加入最多20分钟的随机延迟，避免所有服务器
同时访问主仓。服务器关机错过该窗口时不会在白天补跑，等待下一天即可。
在本机没有直接公网出口时，仓库拉取以非 root 代理服务账号通过受出口守卫保护的本地
SOCKS 上游完成，不复制用户 token。新生成的 `config/auto-update.env` 在每次执行时读取
同目录的 `auth-proxy.env`，由同一上游主机和端口生成更新器出口，不单独写死端口。
已有 `auto-update.env` 按安装约定保留；旧版中固定的
`REPO_AUTO_UPDATE_FETCH_ALL_PROXY` 不会自动改变。升级时需由管理员将该文件中的
出口配置段替换为目标版本 `config/auto-update.env.in` 的动态读取段，并替换安装路径占位符；
保留其他本地更新策略。更新器只接受目标分支历史中的完整 commit，先以
非 root 代理账号运行候选仓库测试，成功后才安装。它保留本地配置、白名单、状态和
日志，也不会运行 `systemctl restart`。完整版本标记为 `pending-activation`，在管理员
下次计划重启或服务器开机时激活。管理员也可以在本机开启下述热更新。

自动更新意味着主仓代码最终会在服务器上运行，应严格保护仓库写权限、主分支合入权限
和管理员账号。自动更新会同步应用文件和全部 systemd unit，并执行 daemon-reload，
但不会 enable、start 或 restart 服务；已运行进程保持不变，新 unit 在下次启动时生效。
安装失败时，适配器同时恢复此前的应用目录和 unit，避免新旧版本混用。

### 不中断现有连接的热更新

管理员在本机 `config/auth-proxy.env` 中设置 `PTO_AUTH_PROXY_HOT_RELOAD=1`。
默认关闭。首次启用需让主代理和系统托管的个人 authd 在正常启动时加载支持热更新的版本。
旧进程可以继续使用到下次维护窗口。用户无需执行额外命令，更新器不会调用个人
`refresh`、重启 Codex 或轮换令牌。

之后每次自动更新通过测试并成功安装，适配器都会核对安装文件和候选提交，再原子发布
`app/auth-proxy/hot-release`。运行中的服务每 5 秒检查一次本地标记，分别核验目录与
文件归属、内容摘要、接口和启动参数。两个代理入口共用一次切换，个人 authd 独立切换。
已接入的 HTTP CONNECT、SOCKS5 和认证请求由原代码处理到结束，后续连接使用新代码。
端口和认证套接字一直保持监听。手工复制文件或单独安装不会触发切换。

查看对应服务日志中的 `hot reload active` 和提交前缀可确认切换。
如果看到 `hot reload rejected`，该进程继续使用上次成功的版本。检查安装目录是否全程由
root 持有、组和其他账号是否没有写权限，再按正常发布流程发布修复或显式回退。
热更新只替换连接处理逻辑。端口、上游、运行账号、守卫、后台调度、加载器和 unit
等启动配置仍在下次正常启动时生效。仓库清单仍使用 `activation=next-restart`。

仓库拉取、清单校验、commit去重、分支祖先检查、锁和版本标记均位于独立的
`modules/repo_auto_update/`。该目录不引用 auth-proxy 名称，可以整体复制给其他工具。
接入方只需提供一份root管理的配置以及两个适配器入口：非root候选验证和root安装。
auth-proxy自己的适配器是 `scripts/auto-update-adapter.sh`；业务备份、测试和安装逻辑
不会混入通用模块。完整复用接口见模块内 `README.md` 和 `example.env`。

## 开发

仓库结构：

```text
bin/pto-auth-proxy                 # 统一命令入口
config/auth-proxy.env.example      # 非敏感配置模板
scripts/install.sh                 # 只安装，不自动生效
systemd/pto-auth-proxy.service.in  # 非 root service 模板
systemd/pto-auth-proxy-egress-guard.service.in # 上游端口访问控制
systemd/pto-auth-proxy-authd@.service.in # 每用户 authd 系统级模板
systemd/pto-auth-proxy-authd-members.service.in # 开机启动全部授权用户 authd
modules/repo_auto_update/          # 可复制的通用主仓更新模块
skills/pto-auth-proxy/SKILL.md     # 仓库级 AI Skill
tests/                             # 可重复自动测试
auth_proxy.py                      # SOCKS5 / HTTP CONNECT 主进程
authd.py                           # 每用户 PAM 认证进程
status_proxy.py                    # 一行式用户就绪检查
join-proxy.sh                      # 交互式用户接入
leave-proxy.sh                     # 用户注销、token 撤销与 shell 清理
configure-shell.sh                 # 幂等生成用户代理环境
update/rollout.json                # 主仓发布控制清单
scripts/auto-update-adapter.sh     # auth-proxy验证/安装适配器
refresh_proxy.py                   # 本人认证刷新及单次复测
proxy_apps.py                      # 当前用户应用环境检查和重启
hot_reload.py                      # 发布校验和新连接处理逻辑切换
test_proxy.sh                      # 端到端连接及内容检查
config/whitelist.txt               # 初始白名单
```
