# Auto-FIX-CVE

[English](README.md) | **繁體中文**

Auto-FIX-CVE 會找出你的專案所用套件裡已知的資安漏洞（CVE），指出你自己的程式碼哪幾行用到有問題的部分，然後幫你修掉。CVE 是已知資安漏洞的公開編號，例如 CVE-2021-23337。

多數掃描工具只會說「升級到 X 版」。但升級可能把你的程式弄壞，有時候也根本沒有修好的版本可以升。這個工具會先升級，並修復升級後壞掉的程式碼。不能升級時，它會把上游的修補（稱為 backport）搬到你現在用的版本裡。修改只有在你的測試仍然通過時才會保留，否則就還原。

在八個會弄壞程式碼的真實安全升級案例中（marked、PyJWT、urllib3、Werkzeug 等，涵蓋 npm、uv、Poetry、Pipenv），它修掉全部 57 個漏洞，專案測試也都還是通過。其中六次程式碼修復，模型各只花一輪，總共約 $0.12。見 [Benchmark](#benchmark)。

專案還在早期開發階段。

## 運作方式

1. 掃描。讀取 lockfile（記錄依賴套件確切版本的檔案），向 [OSV.dev](https://osv.dev)（公開的漏洞資料庫）查詢已知 CVE、修復版本和修復 commit。
2. 找出使用處。解析你的原始碼，列出每個 import 或呼叫到該套件的位置。每筆結果會標成 `LIKELY REACHABLE`（你的程式呼叫了 advisory 點名的 API）、`imported`（有引入）或 `not imported`（沒引入）。
3. 擬定計畫。每個套件會選一種做法：升級（upgrade）、override（用在間接依賴的套件）、backport，或跳過（skip）。計畫會先列給你看，等你確認。
4. 修復。升級時會先跑你的檢查（build、typecheck、測試）。檢查失敗的話，語言模型會讀失敗訊息並修改你的呼叫處，預設最多 3 輪。backport 則是請模型把上游的修復 commit 移植到已安裝的套件。
5. 驗證。你的檢查必須通過，重新掃描必須乾淨。backport 還要有一支 PoC（proof of concept，重現漏洞的小程式）：在未修補的套件上要能重現漏洞，修補後要不能重現，重新安裝之後也要一樣。

其他細節：

- 每個建議的升級目標都會再用 OSV 檢查一次，避免升級後落到另一個 CVE。已被撤下（PyPI、crates.io 的 yanked）或標為棄用（npm 的 deprecated）的版本會被跳過。
- Go 和 Rust 的 advisory 會列出有問題的函式，可達性分析就用這份清單。間接依賴的套件，會指向你用到「把它帶進來的直接依賴」的那一行。
- backport 會由一支沒有任何依賴的小型 `postinstall` 腳本在每次安裝後重新套用，這支腳本會 commit 進你的 repo。

## 支援範圍

| 生態系 | Lockfile | 修復 |
|---|---|---|
| JavaScript / TypeScript | `package-lock.json`、`npm-shrinkwrap.json`、`pnpm-lock.yaml`（v6-v9）、`yarn.lock`（classic 與 Berry） | npm、pnpm、Yarn；backport 僅限 npm |
| Python | `uv.lock`、`poetry.lock`、`Pipfile.lock`、固定版本的 `requirements.txt` | uv、Poetry、Pipenv（單純的 `requirements.txt` 不能修） |
| Go | `go.mod` | 修改 `go.mod`、執行 `go mod tidy`，用 `go build` 和 `go test` 驗證 |
| Rust | `Cargo.lock` | 修改 `Cargo.toml` 或執行 `cargo update --precise`，用 `cargo build` 和 `cargo test` 驗證 |
| .NET（C#） | `packages.lock.json`，或 `obj/project.assets.json`（每次 `dotnet restore` 都會產生） | 修改 `.csproj` 或 `Directory.Packages.props`、執行 `dotnet restore`，用 `dotnet build` 驗證（測試專案另外跑 `dotnet test`） |

Python 目前不支援 backport。Python 的套件管理工具沒有安裝後的 hook，對已安裝檔案打的補丁在下次 `uv sync` 或 `pip install` 時會悄悄消失。Python 也沒有像 Node 那樣內建的權限沙箱，所以根據不可信的 advisory 文字產生的 PoC，沒辦法被同等程度地隔離。

間接（transitive）依賴的套件，`fix` 會用 npm 與 pnpm 的 override、uv 的 constraints、`cargo update --precise`，或在 .NET 直接加一個 `PackageReference`。Poetry 與 Pipenv 沒有 override 機制，所以那裡的 Python 間接依賴只會回報，不會修改。

## 安裝與執行

需要 Node.js 22.12 以上，以及上表其中一種 lockfile。`scan` 只需要能連到 OSV 的網路。`fix` 另外需要專案本身的套件管理工具，以及已登入的 Claude Code CLI（`claude`，見 [LLM backend](#llm-backend)）。

直接從 GitHub 執行：

```bash
npx github:KJLavender/Auto-FIX-CVE scan path/to/project
```

或從 clone 下來的專案執行，以下範例都用這種寫法：

```bash
npm install                                 # 同時會建出 dist/
node dist/cli.js scan   path/to/project     # 回報 CVE，以及你的程式用到它的位置
node dist/cli.js fix    path/to/project     # 擬計畫、確認、修復、驗證
node dist/cli.js verify path/to/project     # 重跑 backport 的 PoC（給 CI 用）
node dist/cli.js doctor                     # 看有哪些工具可用，各自啟用什麼功能
```

`scan` 輸出範例（來自 `test/fixtures/vuln-app`）：

```
lodash@4.17.20  (direct)  LIKELY REACHABLE
  [HIGH] GHSA-35jh-r3h4-6jhm (CVE-2021-23337)  Command Injection in lodash
      fix: https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c
  → safe version: 4.18.1
  used in 2 place(s):
    src/render.ts:5:20  template  const compiled = _.template(userTemplate); ← named in GHSA-35jh-r3h4-6jhm, ...
    src/render.ts:6:19  merge     return compiled(merge({}, data));

minimist@1.2.5  (direct)  not imported by your code
  [CRITICAL] GHSA-xvch-5gv4-984h (CVE-2021-44906)  Prototype Pollution in minimist
  → safe version: 1.2.6
```

這裡的安全版本是 4.18.1 而不是 4.18.0：4.18.0 雖然修了 CVE，但在 npm 上被標為棄用，所以跳過。

## 指令

### scan

```bash
node dist/cli.js scan path/to/project --json                # 機器可讀的輸出
node dist/cli.js scan path/to/project --no-dev              # 略過只在開發時用的依賴
node dist/cli.js scan path/to/repo -r                       # monorepo 裡的每個專案
node dist/cli.js scan path/to/project --min-severity high   # 隱藏 low 和 moderate
```

目錄裡同時有 JavaScript 與 Python 的 lockfile，兩邊都會掃。`-r` 會走訪子目錄，並把結果合併成一份報告。結束代碼：`0` 沒發現漏洞，`1` 發現漏洞，`2` 發生錯誤。

`--fail-on` 決定什麼情況下結束代碼是 `1`：

| 值 | 在什麼情況失敗 |
|---|---|
| `any`（預設） | 只要有任何漏洞 |
| `likely` | 有漏洞很可能被你的程式碼觸及 |
| `high` | 嚴重度為 high 或 critical |
| `risk` | 漏洞已知正被利用，或嚴重度 high／critical 且被你的程式觸及 |
| `none` | 永遠不失敗 |

只看嚴重度會擋太多：一個你根本沒呼叫到的 HIGH advisory，可能讓建置卡好幾週。`risk` 只對現在真正要緊的情況失敗。「已知正被利用」指的是列在 CISA 的 [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 清單裡。每個 CVE 也會附上 [EPSS](https://www.first.org/epss/) 分數，這是它未來 30 天內被利用的機率估計。`--epss-threshold 0.1` 會讓 `risk` 對分數 10% 以上的漏洞也失敗。

`scan` 的其他選項：

```bash
node dist/cli.js scan . --triage --max-cost 0.20            # 由模型判斷可達性；花費上限（美元）
node dist/cli.js scan . --sarif results.sarif --markdown summary.md
node dist/cli.js scan . --baseline .autofix-baseline.json --update-baseline   # 只做一次，並 commit 這個檔案
node dist/cli.js scan . --baseline .autofix-baseline.json                     # 之後：只有新漏洞會失敗
node dist/cli.js scan . --vex app.vex.json                  # 輸出 OpenVEX 文件
node dist/cli.js scan . --sbom api.cdx.json                 # 掃 SBOM，不掃 lockfile
```

- `--triage` 讓模型讀 advisory 和每個呼叫處附近的程式碼，回答 `reachable`、`not reachable` 或 `unclear`，並附上理由。每個專案最多判斷 10 個套件（`--triage-limit`）。每次執行的答案可能不同，請當作審查的輔助。Python 範例中，五個套件約 $0.15。
- `--sarif` 輸出 SARIF 報告。這是 GitHub code scanning 讀的格式，所以警示會出現在 lockfile 那一筆，以及你程式碼中呼叫有漏洞 API 的那幾行。
- `--baseline` 給老專案用。先把現有的漏洞記下來，之後只有新漏洞會讓建置失敗，舊的仍會留在報告裡。
- `--vex` 輸出 [OpenVEX](https://openvex.dev) 文件，Trivy 等其他掃描工具可以讀。裡面只放這個工具能佐證的聲明：模型判定為不可達的套件、附有理由的 ignore 規則，以及驗證過的 backport。
- `--sbom` 接受 CycloneDX 或 SPDX 的 JSON 檔（例如 `trivy image` 的輸出），用來檢查已經部署的映像檔。它會檢查 npm、PyPI、Go、crates.io、NuGet 的套件，以及 Debian、Ubuntu、Alpine、AlmaLinux、Rocky Linux 的 OS 套件。其他系統只計數，不檢查。`--os-list <file>` 會輸出已修復 OS 套件的版本釘選清單，給離線鏡像使用。沒有原始碼就無法判斷可達性，所以請用 `--fail-on any`、`high` 或 `risk`。

惡意套件（例如 `event-stream` 3.3.6）來自 OpenSSF 的惡意套件資料庫和 GitHub 的 malware advisory。它們會排在最前面、標為 critical，除了 `none` 之外每個 `--fail-on` 等級都會失敗，也不能被 ignore。`fix` 在有乾淨版本時會換掉有問題的版本，否則會叫你移除該套件。請把這台機器上的機密視為已外洩，因為那個套件在安裝時就已經執行過。

### 接受風險

想刻意不修某個漏洞，把它記在 `.autofix-cve.json`。理由是必填，另外可以加 `until` 日期，到期後會重新提醒你審查：

```json
{
  "$schema": "https://raw.githubusercontent.com/KJLavender/Auto-FIX-CVE/main/schema/autofix-cve.schema.json",
  "backports": [],
  "ignore": [
    { "id": "CVE-2021-44906", "package": "minimist", "reason": "only parses our own build script arguments", "until": "2027-01-01" }
  ]
}
```

`id` 可以是 GHSA、PYSEC、GO、RUSTSEC 或 CVE 編號。被忽略的漏洞不會出現在結果、`--fail-on`、SARIF 和 `fix` 裡，`scan` 會連同理由另外列出。沒寫理由或已過 `until` 日期的規則不會生效，`scan` 會說明。

### fix

```bash
node dist/cli.js fix path/to/project --dry-run          # 只顯示計畫
node dist/cli.js fix path/to/project --check "npm test" # 自訂驗證指令
node dist/cli.js fix path/to/project --only marked      # 只處理一個套件
node dist/cli.js fix path/to/project --lockfile uv.lock # JS 與 Python 並存時，指定一個
node dist/cli.js fix path/to/project --no-breaking      # 只做 semver 相容的升級
node dist/cli.js fix path/to/project --prefer-backport  # 遇到破壞性升級改用 backport
node dist/cli.js fix path/to/project --no-backport      # 永遠不修補已安裝的套件
node dist/cli.js fix path/to/project --yes              # 不詢問（給 CI 用）
node dist/cli.js fix path/to/project --max-cost 0.50    # 花到 $0.50 就不再呼叫模型
node dist/cli.js fix path/to/project --pr               # commit 到新分支並開 pull request
```

`fix` 會先印出計畫，改任何東西之前都會先問你：

```
Plan
  skip     axios 0.21.0 → 0.34.0  breaking upgrade with no build/test command to verify it (pass --check); no backport possible
  upgrade  lodash 4.17.20 → 4.18.0  5 vulns, likely
  upgrade  minimist 1.2.5 → 1.2.6  1 vuln, not-imported
  verify with: (none found)
  Nothing is downgraded. Failed fixes are rolled back.
Apply 2 change(s)? [y/N]
```

它怎麼選做法：

| 情況 | 做法 |
|---|---|
| 修復版本與現有版本 semver 相容 | upgrade（直接依賴），或 override（間接依賴，綁定確切的有漏洞版本，其他副本不受影響） |
| 修復版本是破壞性升級，且有檢查可用 | upgrade；檢查失敗時由模型修復程式碼 |
| 破壞性升級，且設了 `--prefer-backport` 或 `--no-breaking`，或沒有檢查可驗證 | backport |
| 間接依賴需要破壞性升級 | backport |
| 還沒有修復版本，但上游有修復 commit | backport |
| 所有修復輪次後升級仍失敗 | 先還原，再 backport |
| 沒有可移植的修復 commit | skip |

安全規則：

- 絕不降版。它只會移到比現有版本高、且 OSV 回報乾淨的最小版本。
- 先問你。沒有終端機時，除非加 `--yes`，否則拒絕執行。
- 失敗會還原：`package.json`、lockfile、所有被改過的檔案和 `node_modules` 都會復原。模型無法使用，或 `--max-cost` 在中途用完，也一樣會還原。
- 不會卡在互動式提問。子指令不帶 stdin 並設定 `CI=1`，`npx` 也不會自己下載套件。
- git 工作區有未 commit 的修改時會拒絕執行，除非加 `--allow-dirty`，這樣你可以用 `git diff` 檢視結果。

範例，來自 `test/fixtures/breaking-app`（marked 4 移除了可直接呼叫的模組匯出）：

```
FIXED  marked 2.1.3 → 4.3.0  upgrade
  model repair rounds: 1, cost: $0.0260
  model: marked 4.x no longer exports the module as a function; it exposes a named `marked` export. ...
  changed: package.json, package-lock.json, src/render.js
```

升級路徑：你的檢查會在動任何東西之前先跑，所以原本就存在的失敗不會被算在升級頭上。升級後檢查若失敗，模型會拿到失敗輸出、使用處、套件升級前後的匯出內容、changelog 和相關檔案，並以精確的搜尋／取代編輯回應。經過 `--max-attempts` 輪（預設 3）仍失敗，全部還原。

backport 路徑：工具會下載 advisory 連結的修復 commit，請模型寫一支 PoC。PoC 在已安裝的版本上必須回報「有漏洞」，否則那個 CVE 就保持未修並回報。接著模型把修復移植到每一份實際發佈的程式碼（原始碼、CJS 與 ESM 打包檔、壓縮版），重跑 PoC，再跑你的檢查。編輯內容存檔後，套件會被刪除重裝，PoC 再跑一次，證明補丁能撐過 `npm install` 與 `npm ci`。

backport 會在你的 repo 新增這些檔案：

```
.autofix-cve.json                         記錄哪些 CVE 被 backport、對應哪個確切版本
.autofix-cve/apply-patches.cjs            沒有依賴的 postinstall 腳本
.autofix-cve/patches/marked@2.1.3.json    搜尋／取代的編輯內容
.autofix-cve/poc/GHSA-….cjs               證明修復有效的 PoC
```

`scan` 只有在版本完全相同、且補丁確實已套用時，才把這些 CVE 視為已修。版本變了，或安裝時略過了 script，它們會再次被回報。

`--pr` 會把修復 commit 到新的 `autofix-cve/<timestamp>` 分支、推上去並開 pull request。`origin` 在 GitHub 時用 `gh`；其他主機則透過 GitLab REST API 開 merge request，需要在 `AUTOFIX_GITLAB_TOKEN` 放一個有 `api` 權限的 token。描述內容包含每個已修 CVE 的證據、模型對每處程式碼修改的說明、沒修的項目與原因，以及重新掃描的結果。

跨次執行時，`fix` 和 `mitigate` 會把經驗記在 `.autofix-cve/memory.json`：每個套件、每個版本步驟，什麼有效、什麼失敗。下次遇到同一個套件，最相關的經驗會放進模型的提示。只儲存工具自己驗證過的結果。`AUTOFIX_MEMORY=/path/memory.json` 可以讓多個 repo 共用，`--no-memory` 則關閉。

### verify

```bash
node dist/cli.js verify path/to/project
```

重跑所有存下來的 PoC，有漏洞復發就以 `1` 結束，例如用 `--ignore-scripts` 安裝之後。

### mitigate

```bash
node dist/cli.js mitigate path/to/project
```

有時候沒有版本可升。例如 npm 上的 `xlsx` 0.18.5 有 prototype pollution 和 ReDoS 的 advisory，修復版本從未發佈到 npm。`mitigate` 會挑出你的程式碼有呼叫到、又沒有修復版本的漏洞，把 advisory 和你的呼叫處給模型看，請它在那裡加防護：輸入驗證、大小上限、移除危險的 key，或改用同一個 API 較安全的選項。你的檢查沒過就還原。manifest、lockfile 和已安裝的套件都不會被修改，模型也可以回答「沒有適合的防護」。

只要加進去的程式碼還在，這個漏洞就會留在每份報告裡，並標示為已緩解以及剩餘的風險。等修復版本發佈後，請用 `fix` 升級。

### vet

```bash
node dist/cli.js vet lodash@4.17.20 left-pad pypi:requests==2.31.0 go:github.com/gin-gonic/gin@v1.9.0 cargo:serde nuget:Newtonsoft.Json@12.0.1
node dist/cli.js vet axios --deny-license GPL-3.0 AGPL-3.0 --strict --json
```

加入新套件之前的檢查。預設是 npm 套件，其他用 `pypi:`、`go:`、`cargo:` 或 `nuget:` 前綴。沒寫版本就檢查最新版。它會回報：惡意程式（包含已從 registry 撤下的版本）、已知漏洞與修復版本、棄用或 yanked 的版本、發佈時間（比 `--min-age` 天數新，預設 7 天，會給警告，因為被劫持的版本通常幾天內就會被發現），以及授權是否符合 `--allow-license` 或 `--deny-license`。每個套件得到 PASS、WARN 或 FAIL。任何一個 FAIL 時結束代碼為 `1`，加 `--strict` 則警告也算失敗。

### runtime

```bash
node dist/cli.js runtime path/to/repo                  # 回報
node dist/cli.js runtime path/to/repo --fix            # 釘住 base image 版本
node dist/cli.js runtime path/to/repo --fail-on risk --json
```

有些漏洞不在任何套件裡。Node2Shell（CVE-2026-111497）是 Node.js 內建 Brotli 解碼器的錯誤，同一個上游錯誤在 .NET 8.0.33 也修了。掃 lockfile 看不到這類問題。`runtime` 會讀目錄下所有 Dockerfile，檢查它們所用的 Node.js 與 .NET 映像檔。對於固定版本的標籤（`node:22.20.0-slim`），它會列出同一條版本線之後的版本修掉的漏洞。浮動標籤（`node:22-bookworm-slim`）取決於 build 當時 registry 給了什麼，所以只會回報並釘住版本。支援將在 90 天內結束或已經結束時，也會提醒。

`--fix` 會把每個受影響的 `FROM` 行（或提供版本號的 `ARG`）改成同一條版本線的最新版，並保留變體。它不會改大版本。`@sha256` 摘要會被拿掉，因為新的摘要要拉取後才知道。改完請重新 build 並部署。

### audit

```bash
node dist/cli.js audit . --sbom api.cdx.json
```

一次跑完 lockfile 掃描、runtime 檢查和指定的 SBOM。同一個 CVE 出現在多個元件時，會排在最上面，並分別列出各自的修法。Node2Shell 就是例子：同一個 Brotli 錯誤同時存在於 Node.js、.NET 和 Debian 的 `libbrotli1`。只升級其中一個，其他仍然暴露。`--fail-on any|high|risk` 可以把結果變成閘門。預設只回報。

## GitHub Action

```yaml
name: CVE scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # 上傳 SARIF 需要
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci            # 透過 postinstall 套用 backport，verify 需要
      - uses: KJLavender/Auto-FIX-CVE@main
        with:
          fail-on: likely      # any | likely | high | risk | none
```

這個 action 會掃描、在 job summary 寫出表格、把 SARIF 報告上傳到 code scanning，專案有 backport 時再跑 `verify`。輸入參數：`path`、`recursive`、`baseline`、`min-severity`、`fail-on`、`include-dev`、`sarif-file`、`upload-sarif`、`verify`。

## Benchmark

八個真實的、會弄壞（或可能弄壞）程式碼的安全升級。每個都是一個附測試的小專案，放在 `bench/cases`。`npm run bench` 會把每個複製到暫存目錄，執行 `fix --yes`，再量測結果：

| 案例 | 升級 | 漏洞數 前 → 後 | 結果 | 模型輪數 | 改動的原始碼行數 | 成本 | 時間 |
|---|---|---|---|---|---|---|---|
| js-jsonwebtoken | jsonwebtoken 8.5.1 → 9.0.0 | 3 → 0 | fixed | 0 | 無 | $0.000 | 6s |
| js-marked | marked 2.1.3 → 4.3.0 | 2 → 0 | fixed | 1 | +1 −1 | $0.015 | 11s |
| js-xml2js | xml2js 0.4.23 → 0.5.0 | 1 → 0 | fixed | 0 | 無 | $0.000 | 4s |
| py-poetry-pyjwt | pyjwt 1.7.1 → 2.15.1、pytest 8.4.2 → 9.1.1 | 12 → 0 | fixed, fixed | 1 | +2 −2 | $0.025 | 36s |
| py-pipenv-urllib3 | urllib3 1.26.5 → 2.8.0 | 10 → 0 | fixed | 1 | +1 −1 | $0.019 | 23s |
| py-pyjwt | pyjwt 1.7.1 → 2.15.0 | 11 → 0 | fixed | 1 | +2 −2 | $0.024 | 13s |
| py-urllib3 | urllib3 1.26.5 → 2.8.0 | 10 → 0 | fixed | 1 | +1 −1 | $0.018 | 13s |
| py-werkzeug | werkzeug 2.2.3 → 3.1.9 | 8 → 0 | fixed | 1 | +2 −2 | $0.017 | 13s |

57 個已知漏洞全部修掉，每個專案的測試也都還是通過。有六個升級弄壞了程式碼，模型各用一輪、改一兩行就修好：marked 移除了可直接呼叫的匯出、PyJWT 2 要求提供 `algorithms` 且 token 要是 `str`、urllib3 2 把 `method_whitelist` 改名為 `allowed_methods`（uv 與 Pipenv 各一個）、Werkzeug 3 移除了 `url_quote`。模型總成本約 $0.12。數字記錄在 `bench/RESULTS.md`。模型輸出每次執行可能不同。其他情況的一般成本：每次升級修復約 $0.02-0.03，每次 backport 約 $0.07。

## 安全模型

模型不會執行任何東西。呼叫它時不給任何工具，它只能回傳 JSON：判斷、說明，或搜尋／取代編輯。要執行哪些指令（安裝、你的檢查、PoC）由這個工具決定。advisory 文字和上游 diff 都視為不可信的輸入，所以模型的輸出受到限制：

- 程式碼編輯只能是精確的搜尋／取代。不能動 `package.json`、lockfile 或專案以外的任何東西。backport 的編輯只限於被修補的那一個套件內。
- PoC 腳本在 Node.js 的權限模型（`--permission`）下執行：只能讀專案、不能寫檔、不能開子行程、不能載入原生 addon，並有 10 秒逾時。
- 檢查沒通過就什麼都不保留；backport 還要 PoC 也通過。

指令本身只拿到完成工作所需的最小權限：

- 沒有憑證。安裝和檢查拿到的環境只含建置需要的東西（`PATH`、家目錄與暫存目錄、proxy 與 CA 設定、套件管理工具設定）。`GITHUB_TOKEN`、`AWS_*` 之類的 token 和金鑰都不會帶進去，所以剛升級、可能已被入侵的版本的安裝腳本讀不到。安裝真的需要某個變數時（例如私有 registry 的 `NPM_TOKEN`），用 `AUTOFIX_PASS_ENV=NPM_TOKEN` 點名。
- `--ignore-scripts`（`fix` 與 `mitigate` 可用）會讓套件的安裝 script 完全不執行。它同時會關掉 backport，因為 backport 靠專案自己的 `postinstall`。
- 範圍檢查。在 git repo 裡，每次修復後都會拿實際變動和它宣稱要改的範圍比對。如果別的已追蹤檔案被改了，或在敏感位置出現新檔案（CI 設定、`.npmrc`、`.env`、git hook、`Dockerfile`），從修復開始以來的一切都會還原，並回報該次修復失敗。套件管理工具本來就會改寫的目錄（`node_modules`、`vendor`、`.venv`、`target`、`obj`、`.yarn`）不在此限。`--allow-changes <path...>` 可以放行更多。
- 稽核紀錄。`fix` 與 `mitigate` 會寫出 `.autofix-cve/audit/<command>-<time>.jsonl`，每個事件一行 JSON：計畫、每個指令與其結束代碼、每次模型呼叫（提示的 SHA-256 與實際套用的完整回覆）以及結果。`--audit-log <file>` 可改寫到別處，`--no-audit` 關閉。
- 用你自己的沙箱。設定 `AUTOFIX_EXEC_WRAPPER` 後，所有專案指令都會在其中執行；`{dir}` 會換成專案目錄，指令會加在最後一個參數。例如：`docker run --rm -v {dir}:/work -w /work node:22 sh -c`。

## LLM backend

預設透過 Claude Code CLI（`claude -p`）以 headless 模式呼叫模型，工具、設定與 session 歷史都已關閉。它使用你現有的登入，所以不需要 API key。不加 `--triage` 的 `scan` 完全不會呼叫模型。

| 變數 | 預設值 | 說明 |
|---|---|---|
| `AUTOFIX_MODEL` | `claude-sonnet-5-5` | 模型 id |
| `AUTOFIX_EFFORT` | `medium` | 推理強度 |
| `AUTOFIX_LLM_BIN` | `claude` | CLI 執行檔路徑 |
| `AUTOFIX_POETRY`、`AUTOFIX_PIPENV` | `poetry`、`pipenv` | 要用的指令，例如 `uvx poetry` |
| `AUTOFIX_PNPM`、`AUTOFIX_YARN` | `pnpm`、`yarn` | 要用的指令，例如 `npx pnpm@9` |

不方便用本機 CLI 時（例如 CI 裡要走公司的 gateway），把 `AUTOFIX_LLM=openai` 設起來，就會改呼叫任何相容 OpenAI 的 `/chat/completions` 端點：

| 變數 | 預設值 | 說明 |
|---|---|---|
| `AUTOFIX_LLM` | `cli` | `cli` 或 `openai` |
| `AUTOFIX_OPENAI_BASE_URL` | 必填 | 例如 `https://gateway.example.com/v1` |
| `AUTOFIX_OPENAI_API_KEY` | 無 | 以 `Authorization: Bearer …` 送出 |
| `AUTOFIX_MODEL` | 必填 | 該端點提供的模型 |
| `AUTOFIX_OPENAI_JSON` | `json_schema` | `json_schema`、`json_object`，gateway 不支援 `response_format` 時用 `none` |
| `AUTOFIX_PRICE_INPUT`、`AUTOFIX_PRICE_OUTPUT` | `0` | 每百萬 token 的美元價格，讓 `--max-cost` 能計算花費 |

回覆不是合法 JSON，或缺少必要欄位時，會重試一次，仍失敗才讓該次修復失敗並還原。`doctor` 會檢查端點有沒有回應。

## 鏡像與離線使用

所有外部服務都能指向鏡像，適合只能透過 Nexus 之類的 proxy 上網的環境。

| 變數 | 預設值 | 用途 |
|---|---|---|
| `AUTOFIX_OSV_URL` | `https://api.osv.dev/v1` | advisory |
| `AUTOFIX_NPM_REGISTRY` | `npm_config_registry`，否則 `https://registry.npmjs.org` | 跳過棄用的版本 |
| `AUTOFIX_PYPI_URL` | `https://pypi.org/pypi` | 跳過 yanked 的版本 |
| `AUTOFIX_CRATES_INDEX` | `https://index.crates.io` | crates.io 索引 |
| `AUTOFIX_CRATES_API` | `https://crates.io/api/v1` | `vet` 檢查 crate |
| `AUTOFIX_GO_PROXY` | `https://proxy.golang.org` | `vet` 檢查 Go 模組 |
| `AUTOFIX_NUGET_API` | `https://api.nuget.org/v3` | `vet` 檢查 NuGet |
| `AUTOFIX_GITHUB_API` | `https://api.github.com` | backport 的 diff（GitHub Enterprise） |
| `AUTOFIX_EPSS_URL` | `https://api.first.org/data/v1/epss` | EPSS 分數：URL、本機 JSON 檔，或 `off` |
| `AUTOFIX_KEV_URL` | CISA 的 feed | KEV 清單：URL、本機 JSON 檔，或 `off` |
| `AUTOFIX_NODE_RELEASES_URL`、`AUTOFIX_NODE_VULNS_URL`、`AUTOFIX_NODE_CHANGELOG_URL`、`AUTOFIX_NODE_SCHEDULE_URL`、`AUTOFIX_DOTNET_RELEASES_URL` | 官方來源 | `runtime` 的版本與 advisory 資料 |

透過 npm 或 npx 執行時，會自動使用你 `.npmrc` 裡的 registry。連不到 registry 時工具仍可運作，只是無法排除棄用或 yanked 的版本。

## 常見問題

它會自己改我的套件嗎？不會。`fix` 先給計畫，等你輸入 `y`。`scan` 從不修改任何東西。

升級弄壞我的程式怎麼辦？模型會嘗試修復呼叫處。你的檢查還是失敗，就全部還原。沒有檢查可驗證時，不會嘗試破壞性升級。

需要 API key 嗎？不需要，除非你選用 `openai` backend。

## 開發

```bash
npm test            # 單元測試（離線）
npm run typecheck
npm run dev -- scan test/fixtures/vuln-app
npm run bench       # 先 build，再跑 benchmark（會呼叫模型）
```

`test/fixtures/` 底下的 fixture 是刻意留有漏洞的。執行 `fix` 前請先複製到暫存目錄，因為它會直接修改專案。

## 授權

MIT
