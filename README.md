# magpie-autoclaw

将 [VVVVVVVILK/AutoClawProxyAPI](https://github.com/VVVVVVVILK/AutoClawProxyAPI) 打包为原生零依赖的 **Magpie / OpenCode 双区 Provider 插件**（纯 ESM，直接运行在 Magpie 的 Bun 插件宿主中），同时提供 **国际版 (`autoclaw-global`)** 与 **国内版 (`autoclaw-cn`)** 两个独立供应商，全面支持 **Magpie 桌面端** 与 **Magpie Web 端（远程服务器 / Docker / 浏览器）** 完成 **Web 端 OAuth 登录（Zai / Google + 阿里云人机滑块）**、国内版短信登录与凭证迁移导入。

> **重要合规提示**：本项目基于开源项目 `AutoClawProxyAPI`（MIT License）移植，仅限个人学习与技术研究使用，严禁用于任何商业售卖、API 转售、公开/收费共享池或违反上游平台服务条款与法律法规的用途。

---

## 核心特性

- **零外部依赖、零外部二进制**：纯 JavaScript ESM，直接运行在 Magpie 插件宿主中，同时兼容 OpenCode 1.x (`./opencode.mjs`) 与 OpenCode 2.x (`./opencode2.mjs`)。
- **完整实现 Web 端 OAuth 登录（桌面端 + 远程 `magpie web` / Docker 全覆盖）**：
  - **内置交互式 Web 登录页（`magpie.page` + `magpie.page.service`）**：在 Magpie 侧边栏直接提供 **「AutoClaw 登录」** 页面（及供应商菜单 **「Web 端 OAuth 登录」** 快捷入口）。在远程 `magpie web` / Docker 环境下，Magpie Web 自动通过反向代理将插件内置服务暴露在 Magpie 自身地址下，**无需额外开放服务器端口**即可在浏览器完成阿里云滑块验证、获取 Zai / Google 授权链接并粘贴回调换票入池。
  - **浏览器自动回调捕获**：在桌面端或本地浏览器登录时，自动监听 `localhost:46952/auth/callback-google`（Google）或 `localhost:53699/auth/callback-zai`（Zai），授权跳转后自动完成换票并关闭 Magpie 授权弹窗；端口被占用或远程访问时自动回退为粘贴回调链接。
  - **纯弹窗手动 OAuth 模式（CLI / TUI / 无头 Web 兜底）**：支持直接传入 `ali_captcha_verify_param` 换取 `oauth_url` 并通过 Magpie 原生 `method: "code"` 粘贴回调链接完成登录。
- **双区独立供应商设计**：
  - `autoclaw-global`（国际版，`https://autoglm-api.autoglm.ai`）：支持在 Magpie 中独立配置海外代理，互不干扰。
  - `autoclaw-cn`（国内版，`https://autoglm-acceleration-api.zhipuai.cn`）：支持直连、原生手机号 6 位短信验证码登录（桌面端 / Web 端 / CLI 通用）。
- **深度集成 Magpie 原生能力**：
  - **实时模型目录（`provider.models`）**：向对应区域实时请求 `/autoclaw-proxy/proxy/autoclaw-model-config` 同步模型、上下文长度、推理与图片多模态能力；上游瞬时异常时保留上次成功缓存并标记回退。
  - **钱包积分余额与智能路由（`auth.usage`）**：调用 `/agent-assetmgr/api/v2/wallets?biz_app_id=autoclaw` 上报 Magpie 原生钱包余额窗口（`balance` / `积分`），直接参与 Magpie 多账号余额优先智能路由。
  - **每日自动签到（`auth.checkin`）**：对接 Magpie 每日签到任务（`daily_signin`），签到成功后自动调用 `/userapi/v1/user-info` 上报登录活跃。
  - **JWT 智能续期（`auth.refresh`）**：解析令牌 `iat`/`exp`，对 24 小时短效令牌提前 4 小时续期、28 天长效令牌提前 3 天续期，并在刷新后自动写回 Magpie。
  - **批量导入（`auth.import`）**：支持 Magpie 原生「从文件导入账号」，兼容 `AutoClawProxyAPI` 单条凭证 JSON、v1.2.5 批量导出备份包、JSON 数组与 NDJSON，自动按区域分流到 `autoclaw-global` / `autoclaw-cn`。
- **完整保留 AutoClawProxyAPI 协议加固**：
  - 三套独立请求头配置（对话 `X-Tm: mac` + 双通道 Bearer + 同源 16 位 `X-Trace-Id` / `x_trace_id`；UserAPI MD5 签名；国际版 OAuth 固定 `X-Tm: linux` 防 WAF 405）
  - 防 406 规整（自动注入 OpenClaw `system` 身份前缀、改写 Claude Code / Codex / ZCode 等外来客户端身份句、抬升 `< 10000` 的 `max_tokens` 下限、补齐流式 `stream_options.include_usage`）
  - 非流式内部流式聚合（默认将 `stream: false` 在插件内部转 `stream: true` 聚合回标准 JSON，规避上游非流式丢内容问题；空流时自动回退直发）
  - 业务错误信封识别（`410000`/`400000` 标记 `signIn: "expired"`、`810000` 映射 402、限流映射 429 并保留 `Retry-After`、403 风控不误判会话死亡）

---

## 安装指南

### 方式一：命令行一键安装（推荐）

```sh
magpie plugin add github:jzc23/magpie-autoclaw
```

### 方式二：在 Magpie 桌面端或 Web 端界面安装

1. 打开 Magpie 桌面端或 `magpie web` 页面
2. 进入左侧 **Plugins（插件）** → **Add / Install（安装插件）**
3. 输入仓库地址：`github:jzc23/magpie-autoclaw` 并确认安装

### 方式三：本地目录安装

```sh
git clone https://github.com/jzc23/magpie-autoclaw.git
magpie plugin add ./magpie-autoclaw
```

---

## 登录指南

### 1. 国际版 Web 端 OAuth 登录（`autoclaw-global`）

#### 在远程 `magpie web` / Docker 浏览器中登录（推荐）

1. 在 Magpie Web 左侧栏点击 **「AutoClaw 登录」**（或在 **Providers → AutoClaw Global** 右侧菜单点击 **「Web 端 OAuth 登录」**）。
2. 在页面中点击 **「Google OAuth 网页登录」** 或 **「Zai OAuth 网页登录」**，完成弹出的阿里云人机滑块验证。
   - 若某些浏览器环境限制加载滑块脚本，可展开页面中的「手动粘贴 `ali_captcha_verify_param`」兜底区域换取授权链接。
3. 验证通过后点击 **「复制链接」**，在浏览器新标签页中粘贴打开并完成 Google / Zai 授权。
4. 授权完成后浏览器会跳转到 `http://localhost:46952/auth/callback-google?code=...` 或 `http://localhost:53699/auth/callback-zai?code=...`（页面显示“无法访问此网站”属于**正常现象**）。
5. 复制浏览器地址栏中的**完整 URL**，粘贴回「AutoClaw 登录」页面的步骤 3 输入框，点击 **「提交回调链接并保存到 Magpie」** 即可自动入池（支持连续添加多个账号）。

> 若先在 **Providers → Add Provider → AutoClaw Global** 中发起了 OAuth 登录弹窗，再去「AutoClaw 登录」页面完成上述步骤，页面会自动关联并结束该授权弹窗，且复用供应商配置好的代理出口。

#### 在 Magpie 桌面端 / 本机浏览器登录

1. 进入 **Providers → Add Provider → AutoClaw Global**。
2. 选择 **「Google OAuth 网页登录」** 或 **「Zai OAuth 网页登录」**，系统自动在浏览器打开内置 Web 登录页。
3. 完成阿里云滑块验证后自动弹出 Google / Zai 授权页；授权后本机回环端口（`46952` / `53699`）会自动捕获回调并完成入池。

### 2. 国内版短信验证码登录（`autoclaw-cn`）

- **Providers 原生登录（桌面端 / Web 端 / CLI 通用）**：进入 **Providers → Add Provider → AutoClaw CN** → 选择 **「手机号短信验证码登录」** → 输入 11 位中国大陆手机号发送验证码 → 输入 6 位纯数字验证码即可完成登录。
- 也可在左侧栏 **「AutoClaw 登录」** 页面的「国内版短信登录 (CN)」标签页中完成登录。

### 3. 导入已有 AutoClawProxyAPI 账号

- **批量文件导入**：在 Magpie 的供应商页面点击 **Import accounts from a file…**，直接选择 `AutoClawProxyAPI` 导出的单个凭证 JSON、v1.2.5 批量备份包 JSON 或 NDJSON 文件，插件会自动识别双区并分别写入 `autoclaw-global` 与 `autoclaw-cn`。
- **文本粘贴导入**：在登录方式中选择「导入已有账号凭证」或在「AutoClaw 登录」页面的「导入账号 JSON」标签页粘贴即可。

---

## 插件开关与可选配置

### Provider 编辑器开关

- **关闭非流式内部流式聚合 (`disable-stream-fallback`)**：关闭非流式转内部 SSE 聚合，直发 `stream: false`。
- **关闭 System Prompt 防 406 规整 (`disable-system-normalize`)**：跳过 OpenClaw 身份前缀注入与外来客户端名称替换（仅建议调试时使用）。

### 环境变量与插件选项

| 配置项 | 说明 |
| --- | --- |
| `AUTOCLAW_OAUTH_PORT` / 插件选项 `oauthPort` | 内置 Web OAuth 服务监听端口（默认 `18492`） |
| `AUTOCLAW_OAUTH_HOST` / 插件选项 `oauthHost` | 内置 Web OAuth 服务监听地址（默认 `127.0.0.1`） |
| `AUTOCLAW_OAUTH_PUBLIC_URL` / 插件选项 `publicUrl` | 可选，若你将 `18492` 端口反代到了公网域名，填入后登录页与弹窗将优先使用该公网地址而非 `127.0.0.1` |
| `AUTOCLAW_GLOBAL_BASE_URL` / 插件选项 `globalBaseUrl` | 可选，覆盖国际版上游基地址 |
| `AUTOCLAW_CN_BASE_URL` / 插件选项 `cnBaseUrl` | 可选，覆盖国内版上游基地址 |

---

## 运行测试

```sh
bun test
```

## 许可证与致谢

- 原项目：[VVVVVVVILK/AutoClawProxyAPI](https://github.com/VVVVVVVILK/AutoClawProxyAPI)（Copyright © 2026 VILK, MIT License）
- 本项目遵循 MIT License。
