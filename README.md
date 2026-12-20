# YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）

這是一個**無需修改程式碼，只要編輯 YAML 設定檔**就能快速建立誘餌 API（Honeypot）的輕量系統。它會自動記錄所有打進來的探測請求、辨識常見攻擊行為，並透過視覺化儀表板呈現統計分析與匯出報告。

## 核心功能
- **YAML 動態生成誘餌 API**：透過 [`config/endpoints.yaml`](config/endpoints.yaml) 自訂路徑、HTTP Method、回傳狀態碼與假回應（預設內建 `/login`、`/users`、`/admin` 及未定義路徑的 Fallback 回應）。
- **自動記錄與攻擊偵測**：將每筆請求的來源 IP、路徑、Query 參數、Headers 與 Body 存入 SQLite，並即時標記下列可疑行為：
  - **SQL Injection（SQLi）**
  - **路徑穿越（Path Traversal）**
  - **高頻重複登入嘗試（Brute-force）**
  - **路徑列舉（Enumeration）**：同一來源 60 秒內嘗試 5 個以上不同的未定義路徑。
  - **跨站腳本（XSS）、命令注入、伺服器端請求偽造（SSRF）**：儀表板以 MITRE ATT&CK `T1190` 標示疑似探測公開服務弱點的請求。
  - **掃描工具指紋**：依 User-Agent 辨識已知工具，對應主動掃描 `T1595`。技術編號與說明顯示在攻擊分類圖下方。
- **情資儀表板與 CSV 匯出**：內建 Streamlit 儀表板，顯示總請求數、可疑比例、攻擊分類、熱門探測路徑、時間趨勢圖，並支援篩選與 CSV 下載。
- **公開來源 IP 情資**：查詢國家代碼、ASN 與已知惡意標記，並支援防火牆清單及 STIX 2.1 下載。

---

## 快速開始（推薦：Docker 一鍵啟動）

只要本機已安裝 **Docker** 與 **Docker Compose**，不需設定 Python 環境即可啟動整套系統：

```bash
# 1. 下載專案
git clone https://github.com/samko5sam/yaml-honeypot.git
cd yaml-honeypot

# 2. （選用）複製環境變數範本以自訂埠號或設定
cp .env.example .env

# 3. 建置並於背景啟動「API 蜜罐」與「儀表板」
docker compose up -d --build
```

啟動完成後，打開瀏覽器或終端機即可使用：
- **Streamlit 情資儀表板**：`http://localhost:8501`
- **API 蜜罐伺服器**：`http://localhost:8000`

### 馬上試試看（發送模擬探測請求）
你可以透過 `curl` 發送幾筆請求，再到 `http://localhost:8501` 點擊「重新整理資料」觀察偵測結果：

```bash
# 1. 正常存取誘餌端點
curl http://localhost:8000/users

# 2. 模擬 SQL Injection 探測
curl "http://localhost:8000/users?id=1%20OR%201=1--"

# 3. 模擬路徑穿越探測
curl --path-as-is "http://localhost:8000/../../etc/passwd"

# 4. 探測未定義的隱藏路徑（觸發 Fallback 記錄）
curl http://localhost:8000/.env
```

### 常用 Docker 管理指令
```bash
# 查看服務狀態與即時日誌
docker compose ps
docker compose logs -f

# 停止並移除容器（蒐集到的資料會保留在 ./data/honeypot.db）
docker compose down
```

---

## 自訂誘餌 API（免寫程式）

編輯 [`config/endpoints.yaml`](config/endpoints.yaml) 即可調整誘餌端點或暴力破解偵測門檻：

```yaml
detection:
  login_path: "/login"        # 監控重複登入的路徑
  login_threshold: 5          # 時間窗內超過幾次視為 Brute-force
  login_window_seconds: 60    # 滑動時間窗（秒）

fallback:
  status_code: 404
  response:
    error: "Endpoint not found"

endpoints:
  - path: "/login"
    method: "POST"
    status_code: 401
    response:
      error: "Invalid credentials"
```

修改並存檔後，重啟蜜罐容器即可生效（無需重新建置映像檔）：
```bash
docker compose restart honeypot
```

### 有狀態的誘餌：假登入與 session（選用）

預設的 endpoint 是無狀態的：不論先前發生什麼，每次都回固定內容。若想讓誘餌更像真系統，可設定假登入與受保護端點，讓駭客「登入成功」後看到不同資料：

```yaml
session:
  ttl_seconds: 1800      # 假 token 有效期
  cookie_name: "session" # 發給對方的 cookie 名稱
  token_format: "jwt"    # opaque（預設）或 jwt 形狀的誘餌 token
  issuer: "acme-health-api"

endpoints:
  - path: "/login"
    method: "POST"
    status_code: 401          # 帳密錯誤時的回應
    response:
      error: "Invalid credentials"
    login:
      credentials:           # 誘餌帳密，非真實憑證
        - username: "admin"
          password: "admin"
          role: "admin"
        - username: "editor"
          password: "editor"
          role: "editor"
      success_status_code: 200
      success_response:
        token: "$SESSION_TOKEN"   # 自動替換為隨機 token
        user:
          username: "$USERNAME"  # 自動替換為登入的帳號
          role: "$ROLE"
  - path: "/admin"
    method: "GET"
    status_code: 200             # 帶有效 token 時的回應
    response:
      admin: true
      signed_in_as: "$USERNAME"
    headers:
      X-Node: "api-prod-01.internal"
    requires_auth: true
    roles: ["admin"]             # 只有 admin 角色能通過
    unauthorized_status_code: 403
    unauthorized_response:
      error: "Forbidden: admin token required"
    forbidden_response:
      error: "Insufficient privileges"
```

- 帳密符合 `login.credentials` 時，伺服器回傳 `success_response` 並附上 `Set-Cookie`；之後的請求帶 `Authorization: Bearer <token>`、cookie、`X-API-Key` 或 body 中的 `token` 欄位即可通過驗證。
- `requires_auth: true` 的端點在沒有有效 session 時回 `unauthorized_response`；有效時回 `response`（或 `authenticated_response`）。
- `roles: ["admin"]` 會依登入帳號的 `role` 再篩一層：角色不符回 `forbidden_response`。`editor`／`admin` 兩種誘餌帳號可示範差異。
- `authenticated_response` 也可用在不需要登入的端點：未登入看到公開版本，登入後看到私人版本。
- 回應內容與 `headers` 支援佔位符：`$SESSION_TOKEN`、`$USERNAME`、`$ROLE`、`$SESSION_EXPIRES`、`$CLIENT_IP`、`$NOW`、`$REQUEST_ID`。
- 頂層 `server.headers` 可覆寫所有回應的 `Server` 等指紋標頭（搭配 `uvicorn --no-server-header`）。
- session 只存在伺服器記憶體中，重啟即失效，且數量有上限（`max_sessions`）。範例 YAML 的帳密、金鑰與內部主機名稱全是虛構誘餌，不是真實憑證。
- AI 即時假回應也會收到「是否已登入」，對未定義路徑給出與身分一致的回應。

### 客戶輪廓與處置建議（選用）

攻擊分類圖下方的「處置建議」會顯示已偵測類別的建議與預設優先順序。若要依產業和技術堆疊篩選告警並調整優先順序，可在同一份 YAML 中加入頂層的 `customer_profile`。

```yaml
customer_profile:
  industry: healthcare
  technology_stack: [postgresql, login]
```

此例會標示 SQLi、重複登入與掃描工具指紋。攻擊分類圖下方列出告警與優先順序（P1 最高），下一行顯示處置建議。例如，`postgresql` 讓 SQLi 成為相關告警，`healthcare` 將其提高至 P1，建議檢查資料庫存取紀錄並採用參數化查詢。

技術堆疊可填產品名稱或功能標籤，例如 `sql`、`html`、`shell`、`outbound-http`、`filesystem`、`auth`。掃描工具指紋適用於所有輪廓。產業填入 `healthcare` 或 `finance` 時，相關的 SQLi、路徑穿越與重複登入告警會提高至 P1。輪廓套用於查詢時的可疑統計、明細標籤與 CSV，SQLite 保留完整偵測紀錄。

本機執行時，存檔後重新整理儀表板即可套用至歷史資料。使用預設 Docker Compose 時，儀表板讀取映像檔內的設定；修改輪廓後執行 `docker compose up -d --build dashboard`。使用 Coolify 自訂輪廓時，請將同一份 YAML 掛載至 dashboard 容器的 `/app/config/endpoints.yaml`。

---

## 來源 IP 情資與分享

在請求明細下方開啟「分析目前篩選範圍的公開 IP」，即可查看來源的國家代碼、自治系統編號（ASN）及 Feodo Tracker 名單狀態。分析沿用目前的時間、輪廓與明細篩選，僅處理畫面載入的請求。國家代碼來自網路位址登記資料，不能用來判定個人所在地。

在 PowerShell 從專案根目錄下載兩份公開資料。預設 Docker Compose 與本機儀表板共用 `data/`。先下載至暫存檔，成功後再替換，接著重新整理頁面：

```powershell
New-Item -ItemType Directory -Force data | Out-Null
curl.exe -fL https://api.iptoasn.com/data/ip2asn-combined.tsv.gz -o data/ip2asn.tmp
if ($LASTEXITCODE -eq 0) { Move-Item -Force data/ip2asn.tmp data/ip2asn-combined.tsv.gz }
curl.exe -fL https://feodotracker.abuse.ch/downloads/ipblocklist.txt -o data/feodo.tmp
if ($LASTEXITCODE -eq 0) { Move-Item -Force data/feodo.tmp data/ipblocklist.txt }
```

儀表板在本機查詢資料檔。Feodo 名單以檔案修改時間判定新鮮度，滿 24 小時即視為過期。名單過期、無法讀取或時間在未來時，惡意標記顯示「未知」。請定期更新名單並重新整理頁面。回送、內網與無效位址會略過，僅使用 localhost 測試時可能沒有可匯出的項目。

若畫面顯示「目前篩選範圍沒有可分享的公開 IP」，請確認選取的資料庫含公開來源，並檢查時間、攻擊類別與關鍵字篩選。可疑但未列名的公開來源仍可匯出 STIX 觀測；只有有效名單命中時才會啟用防火牆清單下載。

- **防火牆清單**每行一個 IP，只收錄目前篩選範圍內、且被有效 Feodo 名單列出的公開來源。
- **STIX 2.1** 將可疑或已列名來源匯出為 IP 與觀測物件，包含觀測次數及時間。已列名來源另附 Indicator 與來源連結。匯出內容僅含來源情資，不含請求標頭、路徑或本文。

## 環境變數說明

可透過 `.env`（參考 [`.env.example`](.env.example)）或部署平台設定以下參數：

| 變數名稱 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `HONEYPOT_PORT` | `8000` | Docker Compose 對外開放的 API 蜜罐埠號 |
| `DASHBOARD_PORT` | `8501` | Docker Compose 對外開放的儀表板埠號 |
| `HONEYPOT_TRUST_XFF` | `0` | 是否信任 `X-Forwarded-For` 標頭。**部署於反向代理（如 Nginx、Traefik、Coolify）後方時請設為 `1`**，直接對外暴露時請維持 `0` 以免攻擊者偽造 IP |
| `HONEYPOT_CONFIG` | `config/endpoints.yaml` | YAML 設定檔路徑（容器內預設 `/app/config/endpoints.yaml`） |
| `HONEYPOT_DB` | `data/honeypot.db` | SQLite 資料庫路徑（容器內預設 `/app/data/honeypot.db`） |

---

## 本機直接執行（不使用 Docker）

若希望直接在 Python 環境執行（需 **Python 3.11+**）：

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows PowerShell 請改用 .venv\Scripts\activate
pip install -e ".[dev]"        # 若僅需啟動服務不跑測試，可改用 pip install -e .

# 執行自動化測試
pytest tests/ -v

# 終端機 1：啟動 API 蜜罐
uvicorn honeypot.server:app --host 0.0.0.0 --port 8000 --no-server-header

# 終端機 2：啟動儀表板
streamlit run dashboard/app.py
```

---

## 參與開發與測試

想修改程式、執行 `pytest` 自動化測試、跑偵測效能評估（TPR / FPR）或發布新版本映像檔，請參閱 **[開發者指南（DEVELOPMENT.md）](DEVELOPMENT.md)**。

## AI 二次檢查（選用）

規則沒有命中的請求，可交給 Claude 再檢查一次，可疑者標記為 `ai_suspicious`，需人工確認。
啟用後，請求內容（已移除常見的密碼、Token、Cookie 欄位）會送到 Anthropic API，並產生 API 費用。
每 60 秒最多檢查 20 筆最新請求。AI 可能誤判，也可能被請求內容中的指令誤導。

1. 在 `.env` 填入 `ANTHROPIC_API_KEY`
2. `docker compose --profile ai up -d --build`

比較加入 AI 前後的效果：`python -m scripts.evaluate_ai holdout.json`

## AI 即時假回應（選用）

在 `.env` 設定 `AI_LIVE_RESPONSES=1` 與 `ANTHROPIC_API_KEY`，未定義的 GET/POST 路徑會由 Claude 產生假回應。
只會送出方法與過濾後的路徑；相同路徑沿用快取，每日呼叫次數上限為 `AI_LIVE_DAILY_LIMIT`。
超過上限或 API 失敗時回到 fallback。首次回應較慢，且 API 金鑰位於對外服務中，請使用有額度限制的專用金鑰。
