<p align="center">
  <img src="assets/banner.png" width="100%" alt="Kiss-Shot (姬丝秀忒) — 零信任远程算力加密协议" />
</p>

<h1 align="center">Kiss-Shot (姬丝秀忒)</h1>

<p align="center">
  <strong>面向不可信远程 GPU 算力租赁场景的应用层端到端加密（<code>AES-256-GCM</code>）OpenAI 推理网桥与阅后即焚密文信箱。</strong>
</p>

<p align="center">
  <a href="https://github.com/zanex-dev/kiss-shot/actions/workflows/ci.yml"><img src="https://github.com/zanex-dev/kiss-shot/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="#验证与测试套件"><img src="https://img.shields.io/badge/tests-25%2F25%20passing-brightgreen" alt="Tests 25/25 passing" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-v1.3.0-be123c" alt="Version v1.3.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-e11d48.svg" alt="License: PolyForm Noncommercial 1.0.0" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.15%2B-3776AB.svg" alt="Python 3.15+" /></a>
  <img src="https://img.shields.io/badge/codename-Kiss--Shot%20(%E5%A7%AC%E4%B8%9D%E7%A7%80%E5%BF%92)-9f1239" alt="Codename" />
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="CHANGELOG_ZH.md">更新日志</a>
</p>

租用第三方云端 GPU 或 Colab / Jupyter 容器（如 RunPod、Vast.ai、Lambda、AutoDL 等）跑自己的大模型时，平台自带的常规 HTTPS 代理只加密到平台网关为止——你的提示词、系统设定、上传图片和生成结果，依然可能暴露在平台网关日志或共享云盘里。

**`kiss-shot`**（代号：**Kiss-Shot / 姬丝秀忒**，与本地隐私物理护盾 *Heart-Under-Blade / 刃下心* 构成姊妹安全工程）在你的本机（`127.0.0.1`）与远端 GPU 推理进程内存之间直接套上一层端到端加密，让平台代理和共享存储全程只能看到乱码：

- **本地聊天与写代码零改造接入**：在本机提供一个标准的 OpenAI 接口地址（`http://127.0.0.1:18443/v1`），直接填进 OpenAI SDK、Cursor、Continue、OpenWebUI 或 SillyTavern 就能用，出站与回传内容全程加密。
- **异步生图与视频也全程密文排队**：连生图、局部重绘、图生视频这类后台耗时任务（支持 SDXL、FLUX、Wan、HunyuanVideo 等）也全程加密排队并在远端纯内存推理，本地解码确认无误后再销毁云端副本。
- **防扫描、防泄密、不留痕**：每次会话自动换随机密文入口挡掉公网扫描器，本地口令存进系统保险箱，复制口令时也会自动避开云剪贴板同步并定时清理。

👉 想直接部署试跑？跳到 [快速开始](#快速开始)。

> 💡 **阅读提示**：分割线以上用大白话讲清它能干嘛、适合谁用；分割线以下是加密链路、威胁模型与部署细节。如果看到没看懂的密码学或协议术语，直接把本页丢给你的 AI 助手让它用白话解释即可；需要深入审计协议与代码边界的 AI 助手或开发者，请直接查阅下半区的架构、威胁模型与测试说明。

---

## 核心加密与协议机制

1. **透明兼容 OpenAI `/v1` 的流式 AEAD 网桥**：在本地监听 `http://127.0.0.1:18443/v1`（零改造接入 OpenAI SDK、LangChain、Cursor、Continue、OpenWebUI 或 SillyTavern），出站流量全程采用 `PBKDF2-HMAC-SHA256`（`210,000` 次迭代）+ `AES-256-GCM` 逐帧认证加密，内置严格的上下文域分离 AAD（`AAD_PAYLOAD` / `AAD_TICKET` / `AAD_BLOB` / `AAD_ARCHIVE`）与 24 小时签发时效（TTL）防陈旧重放保护。
2. **一次性动态随机路由、防重放与 SSRF 白名单**：远端网关每次启动均随机生成动态路径（`/v1/ks-<随机十六进制>`）与 128-bit 会话盐，封装在加密的 `KISSSHOT_TICKET:...` 握手票据内；配合 `±300s` 时间窗口、有界请求 ID 防重放缓存（`ReplayGuard`）、`BoundedSemaphore` 并发信号量限制与严格的上游路径白名单（`/v1/*`、`/health`），任何外部扫描器探测、越权路由或抓包重放均直接返回 `403 Forbidden`。
3. **SSE 流完整性与防截断校验**：流式响应按行绑定单调递增序号（`kissshot-s2c:<req_id>:<seq>`）与加密结束帧（`EOF:...`）作为 GCM 附加认证数据（AAD），彻底阻断中间人分片乱序、注入与静默截断。
4. **事务级密文队列 v2 与零 WebUI 暴露的本地视觉工作台**：
   - **本地视觉控制台与加密账本**：面向异步文生图/局部重绘/图生视频任务（`MOSS-Image-SFT`、`SDXL`、`FLUX.1`、`Wan 2.1/2.2 T2V & I2V`、`Wan 2.2 TI2V-5B`、`HunyuanVideo-1.5`），本地桌面面板内置离线局部重绘涂抹画板、中心坐标系 `MOSS` 空间构图器、动态 LoRA 强度调节、本地 SQLite WAL 加密任务账本/发件箱（`.kissshot_jobs.sqlite3`）及 `DPAPI` / `POSIX 0600` 加密配方画廊。
   - **原子入队与纯内存推理**：任务经独立 `AAD_QUEUE` 域（自动剥离队列密文中的 `hf_token`）基于 `parent_commit` 乐观并发控制（CAS）原子入队至 `_queue/v2/`，远端守护进程通过 `_claims/<job_id>.json` 租约心跳抢占执行，按固定 40 位 commit SHA 拉取模型权重（剥离全部可执行脚本、MOSS 管线仅允许白名单 SHA-256 校验代码），于纯内存（`BytesIO` / `/dev/shm`）内完成推理与可选分块 `2x Real-ESRGAN` 超分。
   - **双层封装回传与校验后条件销毁**：推理产物打包为双层 AEAD（外层 `AAD_ARCHIVE` + 内层 `WZ_AES` `ZIP_STORED`）并原子提交 `_inbox/` + `_receipts/<job_id>.json`；本机按锁定 `revision` 与 `blob_id` 校验下载、`packet_id` 幂等落盘后**仅对已校验且未变更的分片执行条件销毁**。
5. **本地守护进程、供应链与凭据保险箱加固**：本地口令与令牌采用 Windows `DPAPI`（`CryptProtectData`）或 POSIX `0600` 权限保险箱静态加密；本地控制接口强制 `X-KissShot-Admin-Token` 鉴权，严格校验 `Host` 与 `Sec-Fetch-Site` 阻断浏览器 DNS Rebinding 与跨站探测，清洗响应 `Content-Type`（`nosniff`）防御反射型 XSS；SillyTavern 客户端仅允许显式单 profile 绑定并保留原始配置备份；远端 Notebook 默认绑定 `127.0.0.1`、支持引擎二进制 SHA-256 校验（`verified_engine`）、可选运行时依赖锁（`runtime_lock.py`，默认 `strict=False` 兼容放行）及仅清理 `KISSSHOT_` 敏感行的选择性 IPython 历史擦除，剪贴板口令注入防云同步/防历史记录标记并自动擦除。

---

## 架构拓扑

```mermaid
flowchart LR
    subgraph Workstation["本地工作站（可信）"]
        Client["OpenAI SDK / WebUI / CLI"]
        LocalBridge["kiss-shot (127.0.0.1:18443/v1)"]
        Client -->|"明文 HTTP（仅回环）"| LocalBridge
    end

    subgraph UntrustedNet["边缘代理 / 公网链路（不可信）"]
        Edge["云端入口网关 / 反向代理"]
    end

    subgraph GPUHost["远端 GPU 容器"]
        RemoteGW["RemoteAEADGateway (:8081 /v1/ks-random)"]
        Engine["llama-server / vLLM / Ollama (127.0.0.1:8080)"]
        RemoteGW -->|"解密后本地回环"| Engine
    end

    LocalBridge <-->|"高熵 AES-256-GCM + 序号 AAD"| Edge
    Edge <-->|"不透明二进制 / 密文 SSE"| RemoteGW
```

---

## 威胁模型

| 威胁向量 | 常规 HTTPS 反代 / 穿透隧道 | `kiss-shot` |
|---|---|---|
| 边缘节点终止 TLS 窥探提示词 / 多模态图像 | 在边缘网关暴露明文 | **已防护**（出站前在 `127.0.0.1` 完成 `AES-256-GCM` 密封） |
| 公网扫描器探测推理端口与 API 指纹 | 暴露 `/v1/models` 与服务特征 | **已防护**（每次启动随机动态路由，未鉴权字节直返 `403 Forbidden`） |
| 抓包重放已截获的加密 HTTP 请求 | 缺少应用层防重放保护 | **已防护**（`±300s` 时钟校验 + 有界 `ReplayGuard` 请求 ID 过滤） |
| SSE 流式响应分片乱序或被中间人静默截断 | 无法察觉残缺输出 | **已防护**（逐帧序号 `seq` 绑定 AAD + 强制认证 `EOF` 结束帧） |
| 共享云盘残留批量生成的图片/视频明文 | 容器磁盘落盘明文文件 | **已防护**（`BytesIO` / `/dev/shm` 纯内存 + 外层 `AES-256-GCM` + 内层 `WZ_AES` `ZIP_STORED` + 校验后条件销毁） |
| 跨上下文密文嫁接 / ZIP 压缩炸弹攻击 | 未校归档头与压缩比 | **已防护**（域分离 AAD、24h TTL、拒绝 `ZIP_DEFLATED` 与 `2 GiB` 流式上限） |
| 恶意浏览器标签页探测 `127.0.0.1`（DNS Rebinding / XSS） | 宽松 CORS 或无鉴权回环接口 | **已防护**（严格 `Host` 与 `Sec-Fetch-Site` 校验、`X-KissShot-Admin-Token` 鉴权与 `nosniff` 清洗） |
| 本地磁盘明文口令或云剪贴板历史同步泄露 | 明文 JSON 与常驻剪贴板历史 | **已防护**（Windows `DPAPI` / POSIX `0600` 保险箱 + 排除云同步剪贴板与定时擦除） |

> **边界说明**：应用层端到端加密（E2EE）保护数据在不可信网络/边缘代理中的传输安全，并避免在远端共享磁盘上留下明文。但数据在远端 GPU 进程内存解密执行矩阵计算期间，若宿主机 Hypervisor 本身具备恶意读取物理内存/显存的能力，则超出纯软件加密的防护边界（需依赖硬件机密计算 / H100 TEE 实现宿主机内存隔离）。

---

## 快速开始

### 1. 安装依赖

```bash
git clone https://github.com/zanex-dev/kiss-shot.git
cd kiss-shot
pip install -r requirements.txt
pip install -e .
```

### 2. 启动实时 OpenAI E2EE 加密网桥（CLI 或桌面控制台）

**在远端 GPU 节点**（假设 `vLLM` / `llama-server` / `Ollama` 已绑定在容器内部 `127.0.0.1:8080`）：

```bash
kiss-shot remote-gateway \
  --public-url https://your-pod-8081.proxy.example.com \
  --listen-port 8081 \
  --upstream http://127.0.0.1:8080
```

按提示输入会话口令（仅驻留内存），复制终端打印出的整行 `KISSSHOT_TICKET:...` 握手票据。

**在本地电脑**：

```bash
# 方式 A：启动跨平台桌面图形控制台（点 × 自动缩入右下角托盘保活加密网桥）
kiss-shot panel
kiss-shot panel --minimized   # 可选：启动时直接静默缩入 Windows 系统托盘
kiss-shot shortcut            # 可选（Windows）：一键注册开始菜单与任务栏独立图标快捷方式（附加 --remove 可移除）

# 方式 B：启动纯命令行无头加密代理（自动从剪贴板识别 KISSSHOT_TICKET）
kiss-shot bridge --port 18443
```

随后将任意支持 OpenAI 接口的客户端指向 `http://127.0.0.1:18443/v1` 即可透明使用：

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:18443/v1", api_key="kissshot-local")
stream = client.chat.completions.create(
    model="kiss-shot-llm",
    messages=[{"role": "user", "content": "解释一下带附加数据的认证加密（AEAD）。"}],
    stream=True,
)
for chunk in stream:
    print(chunk.choices[0].delta.content or "", end="")
```

### 3. 远端 Jupyter Notebook 模板

针对交互式云端 GPU 环境，仓库在 [`notebooks/`](notebooks/) 提供了开箱即用的模板：
- [`notebooks/remote_llm_gateway.ipynb`](notebooks/remote_llm_gateway.ipynb) — 纯内存 `AES-256-GCM` 网关，代理容器本地 `127.0.0.1:8080` 的 LLM/VLM 服务。
- [`notebooks/remote_media_worker.ipynb`](notebooks/remote_media_worker.ipynb) — 零落盘文生图/视频推理 Worker，配合 `WZ_AES` 256-bit 加密归档信箱中转。

---

## 验证与测试套件

运行完整的密码学、回环 HTTP/SSE 端到端加密、防重放、防截断检测与仓库卫生校验测试套件：

```bash
python -m unittest discover -s tests -v
```

---

## 许可证

除自带声明的第三方材料外，全仓其余文件适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）。非商业用途按其条款开放；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。

`Required Notice: Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev) | Source: https://github.com/zanex-dev/kiss-shot. Licensed under PolyForm Noncommercial License 1.0.0. For PolyForm Noncommercial License 1.0.0 materials only, uses outside its Permitted Purpose require prior written authorization from zanex-dev.`

**外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。
