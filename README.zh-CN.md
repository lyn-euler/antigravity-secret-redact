<div align="center">

<img src="assets/logo.svg" alt="Secret Redact Logo" width="88" height="88" />

# Secret Redact

**适用于 Google Antigravity 的本地双向密钥脱敏与透明还原插件**

[![Google Antigravity Plugin](https://img.shields.io/badge/Google%20Antigravity-Plugin-4285F4?style=flat-square&logo=google&logoColor=white)](https://github.com/lyn-euler/antigravity-secret-redact)
[![Release](https://img.shields.io/github/v/release/lyn-euler/antigravity-secret-redact?style=flat-square&color=0EA5E9)](https://github.com/lyn-euler/antigravity-secret-redact/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/lyn-euler/antigravity-secret-redact/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white)](https://github.com/lyn-euler/antigravity-secret-redact/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/codecov/c/github/lyn-euler/antigravity-secret-redact?style=flat-square&logo=codecov&logoColor=white)](https://codecov.io/gh/lyn-euler/antigravity-secret-redact)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![零依赖](https://img.shields.io/badge/Dependencies-Zero-16A34A?style=flat-square)](#环境要求)
[![License: MIT](https://img.shields.io/github/license/lyn-euler/antigravity-secret-redact?style=flat-square&color=blue)](LICENSE)

[English](README.md) · **简体中文**

</div>

---

一个零依赖的 **Google Antigravity Plugin**，让 API Key、私钥、JWT、数据库密码与 `.env` 凭据**始终留在本地**——读取文件时自动脱敏，写入、编辑与执行命令时在本地透明还原真值。

## 核心特性

| 能力 | Hook / 组件 | 说明 |
| :--- | :--- | :--- |
| **读文件脱敏** | `PostToolUse` (`read_file`) | 自动识别敏感凭据并替换为确定性占位符 `{{REDACTED:<KIND>:<8-hex>}}` 后再交给模型，多行 PEM 私钥折叠后依然精确保留后续行号。 |
| **本地透明还原** | `PreToolUse` (`write_file`, `edit_file`, `run_command`) | 落盘或执行前在本机自动还原真值；检测到未知或被模型改坏的占位符时直接拒绝（`deny`），防止写坏文件。 |
| **Shell 敏感读取保护** | `PreToolUse` (`run_command`) | 默认对 `cat .env`、`printenv`、`env`、`export -p` 等自动套脱敏管道，保留 Key 与非敏感项、仅脱敏敏感 Value，与 `rtk` 兼容。 |
| **聊天防呆拦截** | `PreInvocation` | 误将明文密钥直接粘贴到聊天框时，在发给模型前自动阻止并提醒。 |
| **可视化审计面板** | MCP App（`EN` / `中文`） | 内置原生面板（右侧辅助面板 `+` 菜单及左侧全局导航栏），实时查看脱敏/还原/拦截记录、Vault 元信息与规则设置。 |
| **可选本地模型** | ONNX NER / Ollama | 可叠加本地小模型识别姓名、住址、身份证号、银行卡等语义 PII，超时自动降级回确定性规则。 |

## 工作原理

```mermaid
flowchart LR
    A["本地文件 (.env / PEM)"] -->|"read_file"| B["PostToolUse Hook"]
    B -->|"脱敏 + 存入 (0600)"| V[("本地 Vault")]
    B -->|"仅含占位符"| M["Antigravity 模型"]
    M -->|"write / edit / run_command"| P["PreToolUse Hook"]
    V -.->|"本地还原真值"| P
    P -->|"真值落盘 / 脱敏输出"| D["本地磁盘 / 安全 Shell"]
```

## 环境要求

- **操作系统**：macOS / Linux（依赖 Python 标准库 `fcntl` 文件锁）
- **Antigravity**：App `v2.39.0+` / CLI `1.5.20+`（支持 `PostToolUse.overwriteResult`）
- **Python**：`3.9+`（仅使用标准库，零第三方依赖，无需编译）

## 快速安装

### 方式 1：通过 Antigravity CLI 安装（推荐）

```bash
agy plugin install https://github.com/lyn-euler/antigravity-secret-redact.git
```

### 方式 2：本地目录 / 软链接安装（适合开发调试）

```bash
# 复制安装
cp -R antigravity-secret-redact ~/.gemini/config/plugins/secret-redact

# 或软链接安装（便于 git pull 更新）
ln -s /path/to/antigravity-secret-redact ~/.gemini/config/plugins/secret-redact
```

安装后在 Antigravity 的 **Customizations → Plugins** 中即可看到 **Secret Redact** 并一键开关（即时生效，无需重启）。

<details>
<summary><strong>内置检测规则（18+ 种密钥与敏感信息类型）</strong></summary>

| 分类 | 规则类型 | 说明 |
| :--- | :--- | :--- |
| **私钥** | `PRIVATE_KEY` | 多行 PEM 私钥，支持跨 `StartLine`/`EndLine` 切片边界自动补全 |
| **AI 与云厂商密钥** | `ANTHROPIC_KEY`, `OPENAI_KEY`, `GOOGLE_API_KEY`, `AWS_ACCESS_KEY`, `HF_TOKEN`, `XAI_KEY`, `GROQ_KEY` | 高精度平台前缀识别 |
| **开发与 SaaS Token** | `GITHUB_TOKEN`, `GITLAB_TOKEN`, `SLACK_TOKEN`, `STRIPE_KEY`, `NPM_TOKEN`, `PYPI_TOKEN`, `SENDGRID_KEY`, `JWT_TOKEN` | 常见标准令牌格式 |
| **Webhook 与认证头** | `WEBHOOK_URL`, `URL_PASSWORD`, `AUTH_TOKEN` | Slack / Discord / 飞书 / 钉钉 Webhook、数据库/HTTP URL 密码、Bearer/Basic 头 |
| **敏感配置赋值** | `ENV_SECRET`, `VAULT_ENTRY` | 敏感 `KEY=value` 赋值（`API_KEY`、`SECRET`、`PASSWORD`、`DSN`、`SALT`、`PAT` 等）；源码文件中自动忽略代码表达式 |
| **可选 PII 与自定义** | `EMAIL`, `PHONE_CN`, `CUSTOM_WORD`, `custom_patterns`, `ML_*` | 可通过 CLI 或面板随时开关与自定义 |

</details>

## 常用配置与管理

插件持久化数据默认存放在 `$PLUGIN_DATA`（独立运行 CLI 时回退到 `~/.gemini/antigravity/plugin_data/secret-redact`），其中 `vault.json` 权限锁定为 `0600`。

```bash
CLI=~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py

# 查看当前配置和存储路径
python3 "$CLI" config show

# 生成默认 config.json（可参考 config.example.json 自定义）
python3 "$CLI" config init

# 开启邮箱 / 中国大陆手机号 PII 脱敏
python3 "$CLI" config set redact_email true
python3 "$CLI" config set redact_phone_cn true

# 添加自定义敏感词（如内部域名、公司代号、固定密码）
python3 "$CLI" config add-word "internal.company.local"

# 添加白名单（避免测试假 Key 误杀）
python3 "$CLI" config allow "sk-test-fixture-"

# 测试某个文件的脱敏效果（只读预览，不会修改原文件）
python3 "$CLI" test .env

# 查看已记录的占位符元信息（不打印明文） / 清空映射表并轮换盐值
python3 "$CLI" vault list
python3 "$CLI" vault clear
```

## 可选：本地模型语义脱敏（ONNX NER / Ollama）

<details>
<summary><strong>展开查看本地 ONNX NER 守护进程与 Ollama / LM Studio / MLX 配置步骤</strong></summary>

### 方式 A：使用附带的本地 ONNX NER 守护进程（CoreML / CPU）

```bash
# 1. 在独立虚拟环境中安装 onnxruntime + gliner（不污染全局 Python）
bash ~/.gemini/config/plugins/secret-redact/scripts/setup_ner_daemon.sh

# 2. 启动本地守护进程（仅监听 127.0.0.1:18421）
~/.gemini/antigravity/plugin_data/secret-redact/ner-venv/bin/python \
  ~/.gemini/config/plugins/secret-redact/scripts/ner_daemon.py --port 18421
```
*（也可不装任何依赖，直接用 `--backend heuristic` 试跑守护进程链路。）*

### 方式 B：复用本机 Ollama / LM Studio / MLX

打开 **Secret Redact 面板 → 规则设置 → 用本地模型查找**：
1. 打开开关，将模式切换为 **Ollama / OpenAI 兼容端点**；
2. 填写端点（如 `http://127.0.0.1:11434/v1/chat/completions`）和模型名（如 `qwen2.5:0.5b`）；
3. 设置置信度阈值（默认 `0.8`），点击 **保存** 与 **测试连接** 即可。

</details>

## 安全边界说明

> [!IMPORTANT]
> **威胁模型**：Secret Redact 定位为**「合作型 Agent 防误操作护栏」**，而非针对恶意 Agent 的操作系统级隔离沙箱。

1. **Hook 为 Fail-Open 机制**：根据 Antigravity 当前 Hooks 规范，用户级 Hook 若发生超时或异常会放行原操作。请避免将 `skip_paths` 设得过宽或编写会回溯卡死的自定义正则。
2. **动态输出盲区**：`PostToolUse` 拿不到原始工具返回值，因此仅能对 `read_file` 重新读取文件脱敏；MCP 工具返回值、浏览器截图、图片/PDF 等非文本读取不在本插件拦截范围内。
3. **`run_command` 还原与 Shell 拦截边界**：
   - `block_secret_commands`（配合 `secret_command_mode`: `"mask"` / `"block"` / `"off"`）默认对常见的 `cat .env` / `printenv` / `env` 等自动脱敏输出，保留 Key、脱敏 Value。
   - 在 `run_command` 中自动还原占位符时，改写后的命令行会被记录到会话轨迹。输出会套脱敏管道，并按字面量擦除本次还原的值；但如果命令先把明文变形再输出（如 `| rev`、`| base64`、`| xxd`、截取子串），擦除无法识别，明文仍可能回流到模型上下文。需要传入真实密钥的命令，请只在可信的命令里使用占位符。
   - 对数据目录的 Shell 访问只按字面量拦截（`vault.json`、`plugin_data/secret-redact`、完整数据目录路径，先去掉引号和反斜杠再匹配）；`read_file` / `write_file` / `edit_file` 另外按 inode 比对，硬链接也会被拦。glob、变量、`$(...)`、运行时解码或脚本内拼接路径都能绕过 Shell 这一层；拷贝出去的 vault 内容在经过脱敏的输出里仍会按 `VAULT_ENTRY` 规则脱敏。
4. **`wrap_commands` 选项**：默认 `false`（与 `rtk` 兼容）。如确需对 `run_command` 输出做脱敏管道包装，可运行 `config set wrap_commands true`（注意：可能与其它改写 `CommandLine` 的插件冲突）。
5. **本地模型端点隔离**：`local_model_url` 默认仅允许本机回环地址（`127.0.0.1` / `localhost` / `::1`）并自动绕过系统 `HTTP_PROXY`，防止未脱敏文本经代理外泄；如需连接局域网服务，需显式在 `config.json` 中设置 `"local_model_allow_remote": true`。

## 开发与测试

```bash
# 运行全部单元测试与端到端测试（零第三方依赖）
python3 -m unittest discover -s tests -v
```

## 开源协议

[MIT](LICENSE) © 2026 ly0u
