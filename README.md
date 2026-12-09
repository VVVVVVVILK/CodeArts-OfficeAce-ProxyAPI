# CodeArts / OfficeAce ProxyAPI

`CodeArts / OfficeAce ProxyAPI` 是一款使用纯 Go 标准库构建的独立多协议 AI 反代网关，聚合华为云 **CodeArts（码道）** 与 **OfficeAce（MaaS）** 双渠道多账号轮询池，支持每日自动签到、实时模型目录同步、可选全局出站代理，以及像素风单页内嵌 Web 控制台（`go:embed` 零外部依赖）。

> **⚠️ 重要合规提示**：本项目仅限个人学习与技术研究使用，严禁用于任何商业售卖、API 转售、有偿代搭、代充代刷、公开/收费共享池或任何违反上游平台服务条款与法律法规的用途。下载、编译或使用本项目即表示您已阅读并同意文末[免责声明](#免责声明)。

- **作者**：`VILK`
- **版本**：`v1.1.0`
- **许可证**：[MIT License](LICENSE)（Copyright © 2026 VILK）
- **技术栈**：Go 1.24+ 纯标准库（零第三方运行时依赖，不启用 CGO，单页控制台使用 `go:embed` 内嵌）

---

## 核心特性

- **双渠道协议支持**
  - **CodeArts（国内站）**：OAuth（PKCE + ES256 DPoP）、`SDK-HMAC-SHA256` 请求签名、单账号 3 并发槽位与 `TM.00001041` 处理、`429` 队列轮询与多号切号、免费额度自动领取、长工具名 64 字符自动截断/还原、流式转非流式聚合、每日自动签到。
  - **OfficeAce**：OAuth 授权与无感续期、`V11-HMAC-SHA256` 订阅/倍率/签到签名、MaaS Basic 凭据自动提取、实时模型目录与计费倍率表交集同步、每日自动签到。
- **多协议 AI 网关**
  - `GET /v1/models`：纯实时暴露已启用活跃渠道的可用模型列表（无有效账号时不暴露任何静态假模型）。
  - `POST /v1/chat/completions`：兼容 OpenAI Chat Completions 协议（流式 SSE、非流式聚合、Tool Calling、多模态输入）。
  - `POST /v1/responses`：兼容 OpenAI Responses API 双向转换（含 `reasoning.effort` 与流式 SSE 事件）。
  - `POST /v1/messages`：兼容 Anthropic Messages API 双向转换（含 `thinking`、Tool Use / Tool Result 与流式 SSE 事件），支持 Claude Code 等客户端。
- **多账号轮询与高可用**
  - 支持短时会话粘性、单账号并发槽位管控与失败自动切号重试。
  - 支持 `vKey-` 独立 API Key 鉴权与面板管理密码隔离、Token 自动续期（防并发重复消费一次性 `refresh_token`）及北京时间每日自动签到去重。
- **像素风内嵌 Web 控制台**
  - 深色 / 浅色双主题切换（`localStorage` 持久化），涵盖「系统概览」「账号管理」「模型列表」「API 密钥」「运行日志」「系统设置」六大模块。
  - 支持 OAuth 登录与手动回调粘贴、JSON/NDJSON 导入导出、四级日志（调试/信息/警告/错误）实时过滤与可选全局代理 URL（`http://` / `https://` / `socks5://` / `socks5h://`）。

---

## 快速启动

### 方式一：使用预编译发布包

解压对应平台压缩包后直接运行：

- **Windows**：双击 `start.bat` 或执行 `codearts2api.exe`
- **Linux / macOS**：执行 `chmod +x codearts2api && ./codearts2api`

首次启动会自动生成默认 `config.json`，访问 `http://localhost:8888` 完成首次管理密码初始化即可使用。

### 方式二：源码编译（Go 1.24+）

```bash
# 运行全部单元测试
go test ./...

# 跨平台无 CGO 干净编译（剥离本机路径与调试符号）
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o codearts2api.exe ./cmd/codearts2api
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o codearts2api ./cmd/codearts2api
GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o codearts2api ./cmd/codearts2api
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o codearts2api ./cmd/codearts2api
```

---

## 免责声明

1. **仅限个人学习与技术研究**：本项目（`CodeArts / OfficeAce ProxyAPI`）仅用于个人学习、技术交流与协议互操作性研究，严禁将本项目（或其源码、编译产物、衍生服务）用于任何形式的商业售卖、API 转售、有偿代搭、代充代刷、公开或收费算力共享池，以及任何违反法律法规的用途。
2. **无官方关联**：本项目为独立开发的开源工具，与华为云（Huawei Cloud）、CodeArts、OfficeAce 或任何其他上游平台及服务商均无任何隶属、合作、授权或背书关系。涉及的商标、产品名称及服务权益均归其各自权利人所有。
3. **合规与风险自负**：通过非官方客户端或网关调用接口、执行自动签到等操作可能违反上游平台的用户服务协议（ToS），并可能引发账号受限、积分清零、封禁及其他合规风险。使用者必须在遵守当地法律法规及个人自用范围内谨慎使用本项目；因使用、修改或滥用本项目产生的一切直接或间接后果（包括但不限于账号损失、数据损失及法律责任）均由使用者本人自行承担，项目作者不承担任何责任。
4. **条款生效**：任何个人或组织在下载、克隆、编译、部署或使用本项目的任意部分时，即视为已充分阅读、理解并完全同意上述全部条款；如不同意，请立即停止使用并删除本项目全部文件。
