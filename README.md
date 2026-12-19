# GitHub 连接器 · GitHubConnector

> 本地 HTTPS 代理，让 GitHub 在受限网络（中国大陆）里也能稳定、快速地访问。  
> Windows · 纯 Python 标准库 · 零第三方依赖 · 不需要管理员权限

## 这是什么

一个只跑在你自己电脑上的小工具：启动后在本机开一个 **只处理 GitHub 系域名** 的
HTTPS 代理（`127.0.0.1:7810`），并通过 Windows 当前用户的 PAC 设置让浏览器自动
走这个代理。**其他网站的流量完全直连；不改 hosts、不改 DNS。**

## 特性

- **真实 IP 线路池**：每个域名内置一份 GitHub 的真实 IP 池，不走被污染的系统 DNS；
  逐条探测延迟与可用性，自动记住最快/可用的线路。
- **失败自动换线 + 并发对冲**：一条线路卡住就自动换 IP 重试；慢的时候并行试探多条
  线路，谁先回谁赢（只对幂等请求对冲，避免重复提交）。
- **无效响应过滤**：自动识别并跳过假 404（GitHub Pages）、4 字节 `OK`（健康检查节点）、
  短错误页（400 / 403 / 429）等不可信响应。
- **连接复用**：上游按 IP 复用 keep-alive 连接。
- **静态资源磁盘缓存**：`githubassets` / `githubusercontent` 资源落盘，二次访问秒开。
- **镜像加速**：API / raw / gist / 归档 zip / Release / git smart-HTTP 走
  `gh-proxy.com` 镜像（网页 HTML 仍走直连竞速）。
- **离线快照**：直连全部失联时，可以回退到之前缓存的网页（响应头 `X-Connector-Stale: 1`）。
- **只动当前用户**：本地 CA 只装进「当前用户」的受信任根证书；PAC 也只写当前用户；
  `--stop` 还原 PAC，`--uninstall` 卸载时连本地根证书一起删除。
- **状态面板 + 统计**：`http://127.0.0.1:7811/` 查看实时状态（请求数、重试、对冲、
  缓存命中、镜像、离线快照等）。

## 环境要求

- Windows 10 / 11
- Python 3.9+（开发与实测：Python 3.14），只用标准库，无需 `pip install`
- 不需要管理员权限

## 快速开始

1. 下载本仓库（Code → Download ZIP，或 `git clone`）。
2. 双击 **`GitHubConnector.cmd`** —— 启动连接器并设置为系统 PAC；若已在运行则显示状态。
3. 用 Edge / Chrome 打开 <https://github.com> 即可。
4. 要停止并还原系统 PAC：双击 **`GitHubConnector-stop.cmd`**。

> `.cmd` 会优先使用 `%LOCALAPPDATA%\Programs\Python\Python314\python.exe`，
> 找不到就用 PATH 里的 `python`。

### 命令行

```bat
python GitHubConnector.py --start       :: 启动（后台守护进程）并接管 PAC
python GitHubConnector.py --stop        :: 停止并还原 PAC
python GitHubConnector.py --status      :: 查看状态
python GitHubConnector.py --uninstall   :: 停止 + 还原 PAC + 删除当前用户根证书
python GitHubConnector.py --reset       :: 重置本地 CA 与派生证书（下次启动重签）
```

其他参数：`--no-pac`（只起代理，不写系统 PAC）、`--no-open`（启动后不自动打开面板）、
`--daemon`（内部使用）。

## 命令行工具（git / curl / pip 等）

它们**不读 PAC**。需要时在对应终端里临时设置代理即可：

```bat
set HTTPS_PROXY=http://127.0.0.1:7810
set HTTP_PROXY=http://127.0.0.1:7810
```

说明：

- 连接器代理对非 GitHub 域名只做直通。
- 上游证书由本地 CA 现签，命令行工具若报证书错误，可让它信任本地 CA：
  - `git -c http.sslCAInfo=%LOCALAPPDATA%\GitHubConnector\ca.crt ...`
  - `curl --cacert %LOCALAPPDATA%\GitHubConnector\ca.crt ...`（schannel 版 curl 可加 `--ssl-no-revoke`）

## 端口与数据目录

| 项目 | 说明 |
| --- | --- |
| 本地代理 | `127.0.0.1:7810`（HTTP CONNECT 隧道） |
| 状态面板 / PAC | `http://127.0.0.1:7811/` ，PAC：`http://127.0.0.1:7811/proxy.pac` |
| 数据目录 | `%LOCALAPPDATA%\GitHubConnector\`（CA 证书、派生证书、缓存、日志、学到的 IP 顺序） |
| 日志 | `%LOCALAPPDATA%\GitHubConnector\connector.log` |

接管的域名（示例）：`github.com`、`www.github.com`、`api.github.com`、`gist.github.com`、
`codeload.github.com`、`raw.githubusercontent.com`、`github.githubassets.com`、
`*.githubusercontent.com`（avatars / user-images / objects / camo / release-assets 等）、
`collector.github.com`、`uploads.github.com`、`docs.github.com`。

## 工作原理（简述）

1. 本机起一个 MITM 代理，用本地 CA 给 GitHub 域名现签证书；浏览器信任本地 CA，
   系统 PAC 只把这些域名指向本代理。
2. 到上游的连接**不走系统 DNS**，直接用内置的真实 IP 池；并且上游握手**不发 SNI**、
   不校验上游证书（避开针对 SNI 的干扰）。
3. 每条请求按优先级尝试线路：失败自动降权换下一个 IP；慢时并发对冲；判定不可信的
   响应直接丢弃重试。API / raw / 归档等再叠一层 `gh-proxy.com` 镜像。
4. 静态资源落盘缓存；网页有短时新鲜缓存与「离线快照」兜底。

## 已知限制

- 镜像 `gh-proxy.com` 是第三方服务：它挂了不影响网页直连，只是 API / raw / 归档会
  回落到直连尝试（会变慢）。
- 只覆盖读 Windows PAC 的浏览器；命令行工具需要手动设 `HTTPS_PROXY`（见上）。
- IP 池与线路可用性随时间变化：如果所有直连线路都失联，等几秒刷新一次；状态面板会
  显示缓存 / 离线快照命中。
- 仅支持 Windows（依赖 Windows 的 PAC 注册表与当前用户证书存储）。

## 设计参考

设计前阅读过开源项目 [gitport-github](https://github.com/zhidiansata/gitport-github)
（Rust）的公开 README，借鉴了其中公开描述的几条思路：本地 MITM 代理 + 当前用户 CA +
PAC 只接管 GitHub 域名、内置真实 IP 表跳过被污染的 DNS、失败重试 / 降权、端口 7810 / 7811。

本仓库是用 Python 标准库独立重写的实现（未使用其源码），并额外加入了：
`gh-proxy.com` 镜像加速、页面离线快照、假 404 / 4 字节 `OK` 等无效节点过滤、状态面板与统计。

## License

[MIT](LICENSE)
