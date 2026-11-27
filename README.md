# Skill Security Auditor / 技能安全稽核器

Zero-dependency, static-only security scanner for AI skills, MCP configurations, GitHub source archives, and npm packages. It never executes target content.

零執行期依賴、純靜態的 AI 技能、MCP 設定、GitHub 原始碼壓縮檔與 npm 套件安全掃描器；絕不執行受檢內容。

## Checks / 檢查項目

- Dangerous commands / 危險命令
- Secret access and secret-plus-network exfiltration / 機密存取與外傳組合
- Network access / 網路存取
- Prompt injection / 提示注入
- Obfuscation and dynamic execution / 混淆與動態執行
- Binary payloads / 二進位檔
- npm lifecycle scripts and MCP shell commands / npm 生命週期腳本與 MCP shell 命令
- Archive traversal, symlink/device, size, and file-count defenses / 壓縮檔路徑穿越、連結、大小與數量防護

## Usage / 使用方式

```bash
python -m skill_security_auditor.cli ./skill --format text
python -m skill_security_auditor.cli --github owner/repo --ref main --format markdown
python -m skill_security_auditor.cli --npm package-name --version 1.2.3 --format json
```

Formats: `text`, `json`, `markdown`. Exit code is `1` for high or critical risk, otherwise `0`.

輸出格式：`text`、`json`、`markdown`。高風險或重大風險時結束碼為 `1`，其餘為 `0`。

## Development / 開發

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Python 3.10+; runtime dependencies: none. / Python 3.10 以上；無執行期相依套件。

## Limits / 限制

Static heuristics can produce false positives and cannot prove safety. Review findings and source code before installation.

靜態規則可能誤報，也無法證明套件絕對安全。安裝前仍應人工檢視結果與原始碼。
