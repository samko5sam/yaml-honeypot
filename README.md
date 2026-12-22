# YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）

本專案是一套可透過 YAML 設定檔快速建立誘餌 API 的輕量化 Honeypot。系統會記錄 HTTP 探測請求、偵測可疑行為，並透過 Streamlit 儀表板提供情資分析、篩選及匯出功能。另支援有狀態的誘餌回應，以及選用的 Claude AI 二次偵測與即時假回應生成。

## 助教快速開始

**不需要 API Key 即可啟動及測試主要功能。** 建議先執行一般模式，確認系統正常後，再視需要啟用 AI。

| 功能 | 一般模式 | AI 模式 |
| --- | --- | --- |
| YAML 誘餌 API、請求記錄 | ✓ | ✓ |
| 規則式攻擊偵測、情資儀表板 | ✓ | ✓ |
| Stateful Responses（假登入、Session、角色驗證） | ✓ | ✓ |
| AI 二次攻擊偵測 | — | 選用 |
| AI 即時假回應生成 | — | 選用 |

### 1. 下載及啟動

需求：已安裝並啟動 Docker（包含 Docker Compose v2），首次建置需可下載依賴套件。以下指令適用於 macOS/Linux 或 Windows 的 Git Bash（建議 Windows 使用 Git Bash，以避免 PowerShell 的 JSON 引號和跨行指令差異）。

```bash
git clone https://github.com/samko5sam/yaml-honeypot.git
cd yaml-honeypot
cp .env.example .env
```

請在新下載的專案中編輯 `.env`，將測試服務限定在本機，並關閉 AI：

```dotenv
HONEYPOT_PORT=127.0.0.1:8000
DASHBOARD_PORT=127.0.0.1:8501
HONEYPOT_TRUST_XFF=0
ANTHROPIC_API_KEY=
AI_LIVE_RESPONSES=0
AI_LIVE_DAILY_LIMIT=50
```

上述 port 設定配合目前 Compose 的主機埠映射格式，會將 API 與儀表板綁定至 loopback。若已有 `.env`，請先確認內容，不必覆蓋既有設定。

```bash
docker compose up -d --build
docker compose ps
```

等待服務啟動後：

| 服務 | 本機網址 |
| --- | --- |
| 情資儀表板 | http://127.0.0.1:8501 |
| API 蜜罐 | http://127.0.0.1:8000 |

快速確認：

```bash
curl -i http://127.0.0.1:8000/health
```

預期取得 HTTP 200 及虛構服務狀態資訊。如果服務尚未就緒，稍候後重新執行；可用 `docker compose logs honeypot dashboard` 排查問題。

### 2. 測試規則式偵測及請求記錄

以下請求只應發送至本機測試用蜜罐。

```bash
# 正常存取（200）
curl -i http://127.0.0.1:8000/users

# 模擬 SQL Injection 探測
curl -i "http://127.0.0.1:8000/users?id=1%20OR%201=1--"

# 模擬存取不存在的端點（一般模式：404）
curl -i http://127.0.0.1:8000/not-configured-demo

# 存取虛構的環境設定檔（已定義的誘餌：200）
curl -i http://127.0.0.1:8000/.env
```

開啟儀表板，點選「重新整理資料」查看請求紀錄、可疑比例及攻擊類別。HTTP 回應狀態與偵測結果是不同概念：蜜罐可以回傳看似正常的誘餌內容，同時記錄可疑探測。

若部分事件未出現在統計中，檢查時間、關鍵字、攻擊類別與客戶輪廓篩選設定。所有原始偵測紀錄仍保留於 SQLite。

### 3. 測試 Stateful Responses（不需 AI）

預設 YAML 模擬虛構的 Acme Health API。未登入與登入後會看到不同內容，並可依假帳號角色限制誘餌端點。

```bash
# (1) 尚未登入：預期 403
curl -i http://127.0.0.1:8000/admin

# (2) 使用虛構 admin 帳號登入：預期 200，並儲存 session cookie
curl -i -c admin-cookie.txt \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}' \
  http://127.0.0.1:8000/login

# (3) 帶入 cookie 存取受保護端點：預期 200
curl -i -b admin-cookie.txt http://127.0.0.1:8000/admin
curl -i -b admin-cookie.txt http://127.0.0.1:8000/users/me

# (4) 比較公開及登入後的 /users 回應
curl -i http://127.0.0.1:8000/users
curl -i -b admin-cookie.txt http://127.0.0.1:8000/users

# (5) 使用虛構 editor 帳號登入，再存取 admin 端點
curl -i -c editor-cookie.txt \
  -H "Content-Type: application/json" \
  -d '{"username":"editor","password":"editor"}' \
  http://127.0.0.1:8000/login
curl -i -b editor-cookie.txt http://127.0.0.1:8000/admin
```

預期 editor 能成功登入，但存取 /admin 時因角色不符而被拒絕。所有帳密、Token、內部主機名稱、資料庫資訊及回應內容均為虛構，不代表任何真實系統。Cookie 檔案僅供本機測試，測試後可自行移除，請勿提交至 GitHub。

---

## 選用 AI 功能

兩種 AI 功能可以分別啟用。一般模式不需要 Claude 帳號或 API Key，Stateful Responses 也不依賴 AI。

### A. AI 二次偵測（AI Review）

規則未命中的請求可由獨立的 AI worker 交給 Claude 進行二次檢查，可疑者標記為 `ai_suspicious`，供人工確認。

1. 在本機 `.env` 中填入自行取得的 `ANTHROPIC_API_KEY`。勿將金鑰貼到 README、報告、終端輸出截圖或 GitHub。
2. 如只想測試二次偵測，保留 `AI_LIVE_RESPONSES=0`。
3. 啟動 AI profile：

```bash
docker compose --profile ai up -d --build
docker compose --profile ai ps
```

發送測試請求至已定義的 API，讓 AI review worker 有可分析的資料：

```bash
curl -i "http://127.0.0.1:8000/users?q=demo"
curl -i "http://127.0.0.1:8000/users?q=%24%7Bjndi%3Aldap%3A%2F%2Fexample.invalid%2Fdemo%7D"
```

第二筆為合成的測試字串；蜜罐不應實際執行其中的內容。等待至少一個檢查週期後重新整理儀表板。Worker 每 60 秒最多檢查 20 筆最新未命中規則的請求，模型可能將其判為可疑或正常。若規則本身已命中，不會再進行這項 AI 二次檢查。

```bash
docker compose --profile ai logs -f ai-review
```

**注意：** 啟用後，經過常見敏感欄位過濾的請求內容會送往 Anthropic API，可能產生費用。過濾並不能保證移除所有敏感資訊，因此請只使用合成測試資料。AI 可能誤判或受到輸入內容中的指令干擾，不能取代人工判斷。

### B. AI 即時假回應（AI Live Responses）

未定義的 GET/POST 路徑可由 Claude 生成合理的虛構回應，增加誘餌的真實感；已定義路徑仍依 YAML 與 session 設定處理。

在 `.env` 中設定自己的金鑰，並調整：

```dotenv
AI_LIVE_RESPONSES=1
AI_LIVE_DAILY_LIMIT=5
```

建議助教先使用較小的每日呼叫上限。如果只想測試即時回應、不啟用二次偵測，先停止可能仍在執行的 AI worker 和服務（不會清除 DB），再重新啟動：

```bash
docker compose --profile ai down
docker compose up -d --build honeypot dashboard
```

若同時需要 AI 二次偵測，則改用：

```bash
docker compose --profile ai up -d --build
```

使用 YAML 未定義的新路徑進行測試：

```bash
curl -i http://127.0.0.1:8000/api/demo-info
curl -i http://127.0.0.1:8000/api/demo-info
```

第一次可能較慢；重複請求可沿用快取。實際狀態碼及回應內容由模型生成，不保證完全一致。AI 接收 HTTP 方法、經過過濾的路徑及登入狀態；超出每日上限或 API 失敗時，則回到 YAML 的 fallback。

Stateful Responses 也能提供登入狀態給 AI 即時回應，使產生的誘餌內容能配合使用者身分。

### 關閉 AI / 結束測試

```bash
docker compose --profile ai down
```

如需重新回到一般模式，將 `.env` 的 `AI_LIVE_RESPONSES` 設為 0，清空 `ANTHROPIC_API_KEY`，再執行 `docker compose up -d --build`。此操作不會刪除 `data/honeypot.db` 中已蒐集的資料。

---

## 核心功能及系統架構

- **YAML 動態 API：** 設定路徑、HTTP Method、狀態碼、回應本文與標頭，以及未定義路徑的 fallback。
- **規則與行為偵測：** SQL injection、路徑穿越、重複登入、路徑列舉（同一來源 60 秒內探測至少 5 個不同未定義路徑）、XSS、命令注入、SSRF、掃描工具 User-Agent 指紋等。
- **MITRE ATT&CK：** 儀表板提供技術對照，例如 T1190（疑似探測公開服務弱點）、T1595（主動掃描）。此分類不代表攻擊已成功。
- **有狀態的誘餌：** 使用 session、角色與動態佔位符，模擬真實 API 的登入及授權行為。
- **選用 AI：** 二次分類未命中規則的流量，以及生成未定義路徑的合理假回應。
- **SQLite / Streamlit：** 儲存請求紀錄，呈現可疑比例、分類、熱門路徑、時間趨勢及明細，並提供 CSV 匯出。
- **情資分析：** 依產業與技術堆疊調整告警優先順序；對公開 IP 進行 ASN、國家代碼及已知惡意來源分析，支援 STIX 2.1 與防火牆清單匯出。

```text
HTTP Request
    |
    v
FastAPI Honeypot <-- YAML Configuration
    |  |  |
    |  |  +-- Optional AI Live Response
    |  +----- Session / Role-aware Decoy
    +-------- Rule-based Detection
    |
    v
SQLite <----- Optional AI Review Worker
    |
    v
Streamlit Dashboard / Threat Intelligence Export
```

## 自訂誘餌 API

主要設定檔為 `config/endpoints.yaml`。以下為基本範例；請先備份設定，避免意外覆蓋預設的 stateful demo。

```yaml
detection:
  login_path: "/login"
  login_threshold: 5
  login_window_seconds: 60

fallback:
  status_code: 404
  response:
    error: "Endpoint not found"

endpoints:
  - path: "/example"
    method: "GET"
    status_code: 200
    response:
      status: "ok"
```

修改設定後：

```bash
docker compose restart honeypot
```

### Stateful Responses 設定

預設配置包含 `session`、`login.credentials`、`requires_auth`、`roles`、`authenticated_response` 等欄位。可以依需求調整假帳號與受保護路徑。

- Session 預設有效期為 1800 秒；存在伺服器記憶體，重新啟動後失效，且數量有上限。
- 假登入成功後可使用 cookie 或 Authorization Bearer token；也支援 X-API-Key 與 body token 欄位。
- 支援 JWT 外觀的誘餌 token 或 opaque token。JWT 外觀不代表是真實服務的授權憑證。
- 支援 `$SESSION_TOKEN`、`$USERNAME`、`$ROLE`、`$SESSION_EXPIRES`、`$CLIENT_IP`、`$NOW`、`$REQUEST_ID` 等回應佔位符。
- `server.headers` 可配置虛構服務指紋，Compose 預設搭配 Uvicorn 的 `--no-server-header`。
- 若只需無狀態的回應，可移除對應 endpoint 的 `login`、`requires_auth`、`roles` 及 `authenticated_response` 設定。

## 客戶輪廓與處置建議（選用）

在 YAML 頂層加入：

```yaml
customer_profile:
  industry: healthcare
  technology_stack: [postgresql, login]
```

儀表板會依產業與技術環境呈現相關告警、優先順序與處置建議。例如 healthcare/finance 環境的相關 SQLi、路徑穿越或登入攻擊可以提高優先順序。掃描工具指紋適用於所有輪廓。優先順序 P1 為最高。

技術堆疊可填產品名稱或功能標籤，例如 `sql`、`html`、`shell`、`outbound-http`、`filesystem`、`auth`。輪廓僅改變查詢時的呈現與相關性，SQLite 保留完整偵測紀錄。

本機模式存檔後重新整理儀表板即可；預設 Docker Compose 中，修改輪廓之後請重新建置 dashboard：

```bash
docker compose up -d --build dashboard
```

Coolify 自訂部署時，請讓 dashboard 使用同一份 YAML 設定（容器路徑 `/app/config/endpoints.yaml`）。

## 公開 IP 情資及匯出（選用）

此功能不影響助教測試核心 API 及偵測功能。在儀表板請求明細中的公開 IP 分析區，可以查看網路登記國家代碼、ASN 及 Feodo Tracker 名單狀態。國家代碼不代表個人的實際所在地。

若需測試，先下載公開資料到專案的 `data/` 目錄：

```bash
mkdir -p data
curl -fL https://api.iptoasn.com/data/ip2asn-combined.tsv.gz -o data/ip2asn.tmp &&
  mv data/ip2asn.tmp data/ip2asn-combined.tsv.gz
curl -fL https://feodotracker.abuse.ch/downloads/ipblocklist.txt -o data/feodo.tmp &&
  mv data/feodo.tmp data/ipblocklist.txt
```

Windows PowerShell 請使用 `curl.exe`、`New-Item -ItemType Directory -Force data` 與 `Move-Item -Force`；僅在下載成功後替換原資料檔。

- Feodo 名單超過 24 小時、無法讀取或檔案時間異常時，惡意標記顯示未知。
- 本機 loopback、私有 IP 和無效位址會略過，僅使用 localhost 測試可能沒有公開 IP 情資可供匯出。
- 防火牆清單只匯出目前篩選範圍內且有效惡意來源名單命中的公開 IP，並不自動修改防火牆。
- STIX 2.1 匯出觀測來源、次數、時間與適用的 Indicator，不包含請求本文、路徑或標頭。

## 環境變數

| 變數 | 預設值 | 用途 |
| --- | --- | --- |
| HONEYPOT_PORT | 8000 | API 主機埠；本機測試建議 127.0.0.1:8000 |
| DASHBOARD_PORT | 8501 | 儀表板主機埠；本機測試建議 127.0.0.1:8501 |
| HONEYPOT_TRUST_XFF | 0 | 直接接收請求時保持 0，避免來源 IP 偽造；僅在可信反向代理且代理妥善處理標頭時啟用 |
| HONEYPOT_CONFIG | config/endpoints.yaml | YAML 設定；容器預設 /app/config/endpoints.yaml |
| HONEYPOT_DB | data/honeypot.db | SQLite 路徑；容器預設 /app/data/honeypot.db |
| ANTHROPIC_API_KEY | 空白 | 選用 AI 功能的 API 金鑰 |
| AI_LIVE_RESPONSES | 0 | 設為 1 啟用 AI 即時假回應 |
| AI_LIVE_DAILY_LIMIT | 50 | AI 即時假回應的每日呼叫上限 |

## 本機 Python 執行與自動化測試（選用）

若不使用 Docker，需 Python 3.11 或更新版本。

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest tests/ -v
```

Windows PowerShell 的環境啟用指令為 `.venv\Scripts\Activate.ps1`。僅需執行服務、不跑測試時可使用 `pip install -e .`。

透過兩個終端機啟動服務：

```bash
# 終端機 1
uvicorn honeypot.server:app --host 127.0.0.1 --port 8000 --no-server-header

# 終端機 2（啟用相同的 Python 虛擬環境）
streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
```

測試包含 YAML 設定、API、偵測規則、路徑列舉、session、AI 偵測和即時回應、儀表板、情資及整合測試。開發與其他評估方式請參閱 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 常用 Docker 指令與疑難排解

| 操作 | 指令 |
| --- | --- |
| 查看服務 | `docker compose ps` |
| 查看一般服務日誌 | `docker compose logs -f` |
| 查看 AI worker 日誌 | `docker compose --profile ai logs ai-review` |
| 重新啟動蜜罐 | `docker compose restart honeypot` |
| 停止所有服務（含 AI） | `docker compose --profile ai down` |

- **無法啟動：** 確認 Docker 已啟動、對應 port 未被佔用，並檢查服務日誌。
- **儀表板沒有紀錄：** 確認 API 正常、已發送請求並重新整理資料，檢查篩選條件。
- **AI 沒有結果：** 確認 `ai-review` 是否已啟動、API Key 是否可用、等待檢查週期、檢查日誌。已命中規則的請求不會進入 AI 二次檢查。
- **更改 YAML 沒有效果：** 重新啟動蜜罐；若更改 customer profile，重新建置 dashboard。
- **需要乾淨的測試資料：** 請使用新下載的專案或備份既有的 `data/honeypot.db`。停止容器不會刪除資料庫，也不必清除原始紀錄才能測試。

## 安全性與限制

此專案為教學用途的 API honeypot 原型，建議在 localhost 或經授權、與正式環境隔離的測試網路使用。請不要將儀表板、資料庫或帶有真實 API 金鑰的服務直接暴露至公網。

所有示範帳號、密碼、金鑰形狀的字串、內部主機名稱及資料均為誘餌，不應在任何真實系統使用。不要使用真實個資或帳密進行測試。請保持 `.env` 私有，不要提交至版本控制；AI 功能可能產生 API 費用，並存在模型誤判與提示注入風險。

系統提供探測紀錄和情資分析，不等同於正式的入侵防禦或自動阻擋系統。
