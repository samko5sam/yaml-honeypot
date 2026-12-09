# YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）

這是一個**無需修改程式碼，只要編輯 YAML 設定檔**就能快速建立誘餌 API（Honeypot）的輕量系統。它會自動記錄所有打進來的探測請求、辨識常見攻擊行為，並透過視覺化儀表板呈現統計分析與匯出報告。

## 核心功能
- **YAML 動態生成誘餌 API**：透過 [`config/endpoints.yaml`](config/endpoints.yaml) 自訂路徑、HTTP Method、回傳狀態碼與假回應（預設內建 `/login`、`/users`、`/admin` 及未定義路徑的 Fallback 回應）。
- **自動記錄與攻擊偵測**：將每筆請求的來源 IP、路徑、Query 參數、Headers 與 Body 存入 SQLite，並即時標記下列可疑行為：
  - **SQL Injection（SQLi）**
  - **路徑穿越（Path Traversal）**
  - **高頻重複登入嘗試（Brute-force）**
  - **跨站腳本（XSS）、命令注入、伺服器端請求偽造（SSRF）**：儀表板以 MITRE ATT&CK `T1190` 標示疑似探測公開服務弱點的請求。
  - **掃描工具指紋**：依 User-Agent 辨識已知工具，對應主動掃描 `T1595`。技術編號與說明顯示在攻擊分類圖下方。
- **情資儀表板與 CSV 匯出**：內建 Streamlit 儀表板，顯示總請求數、可疑比例、攻擊分類、熱門探測路徑、時間趨勢圖，並支援篩選與 CSV 下載。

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
uvicorn honeypot.server:app --host 0.0.0.0 --port 8000

# 終端機 2：啟動儀表板
streamlit run dashboard/app.py
```

---

## 參與開發與測試

想修改程式、執行 `pytest` 自動化測試、跑偵測效能評估（TPR / FPR）或發布新版本映像檔，請參閱 **[開發者指南（DEVELOPMENT.md）](DEVELOPMENT.md)**。
