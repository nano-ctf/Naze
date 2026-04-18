---
description: 全 Bug Bounty ツールを一括インストール
allowed-tools: Bash, Read, Write
---

# /install-tools

全 Bug Bounty ツールを `scripts/install/install_all.sh` を通じて一括インストールします。
インストール結果を解析し、失敗したツールの代替手段を提案します。

## 実行手順

### 1. インストールスクリプトを実行

```bash
bash ${BB_HUNTER_ROOT}/scripts/install/install_all.sh 2>&1 | tee /tmp/bb_install_log.txt
INSTALL_EXIT=$?
```

### 2. インストール結果を解析してサマリーを表示

```bash
echo "=== インストール結果サマリー ==="

TOOLS=(subfinder amass assetfinder httpx nmap nuclei katana ffuf feroxbuster
       dalfox sqlmap interactsh-client gitleaks trufflehog gowitness arjun kiterunner)

SUCCEEDED=()
FAILED=()

for tool in "${TOOLS[@]}"; do
  if command -v "$tool" &>/dev/null; then
    VER=$("$tool" --version 2>&1 | head -1 || echo "version unknown")
    SUCCEEDED+=("$tool ($VER)")
  else
    FAILED+=("$tool")
  fi
done

echo ""
echo "✓ インストール成功 (${#SUCCEEDED[@]}/${#TOOLS[@]}):"
for s in "${SUCCEEDED[@]}"; do echo "  - $s"; done

echo ""
if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "✗ インストール失敗 (${#FAILED[@]}):"
  for f in "${FAILED[@]}"; do echo "  - $f"; done
else
  echo "✓ 全ツールのインストールが完了しました。"
fi
```

### 3. 失敗したツールの代替手段を提示

失敗したツールがあった場合、以下の代替インストール方法を試してください:

| ツール | 代替インストール方法 |
|--------|---------------------|
| `subfinder` | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `amass` | `go install -v github.com/owasp-amass/amass/v4/...@master` または `apt install amass` |
| `assetfinder` | `go install github.com/tomnomnom/assetfinder@latest` |
| `httpx` | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `nmap` | `apt install nmap` または `brew install nmap` |
| `nuclei` | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `katana` | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `ffuf` | `go install github.com/ffuf/ffuf/v2@latest` または `apt install ffuf` |
| `feroxbuster` | `curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh \| bash` |
| `dalfox` | `go install github.com/hahwul/dalfox/v2@latest` |
| `sqlmap` | `pip install sqlmap` または `apt install sqlmap` |
| `interactsh-client` | `go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest` |
| `gitleaks` | `go install github.com/gitleaks/gitleaks/v8@latest` または GitHub Releases から DL |
| `trufflehog` | `curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \| sh` |
| `gowitness` | `go install github.com/sensepost/gowitness@latest` |
| `arjun` | `pip install arjun` または `pipx install arjun` |
| `kiterunner` | GitHub Releases: `https://github.com/assetnote/kiterunner/releases` からバイナリ取得 |

### 4. CLAUDE.md のツールバージョン欄を更新

```bash
bash ${BB_HUNTER_ROOT}/scripts/pt-common/health_check.sh \
  | python3 -c "
import json, sys
data = json.load(sys.stdin)
print('=== ツールバージョン (CLAUDE.md 更新用) ===')
for name, info in data['tools'].items():
    status = '✓' if info['installed'] else '✗'
    ver = info['version'] or 'not installed'
    print(f'{status} {name}: {ver}')
"
```

インストール確認後、CLAUDE.md の「ツールバージョン」セクションを上記の出力で更新してください。
