# AGENTS.md — YAML 設定驅動的 API 蜜罐：行為探測情資蒐集系統

## 專案概述
- **主題**：YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）
- **組別**：第四組（3 人）
- **PoC 目標**：證明可透過 YAML 設定檔動態產生誘餌 API endpoint，擷取並分類可疑探測請求（不需修改 Python 程式碼即可調整 endpoint）。

## 核心功能與預期成果
1. **YAML Endpoint 生成器**：讀取 YAML（路徑、HTTP method、狀態碼、固定回應），動態建立誘餌 API（預設包含登入 `/login`、使用者資料 `/users`、管理頁面 `/admin`），並妥善處理未定義的 endpoint。
2. **請求紀錄與規則式偵測**：將每筆請求（時間戳、IP、路徑、HTTP method、query parameters、body/headers 等）存入 SQLite，統計各路徑探測次數，並標記下列可疑行為：
   - 類 SQL Injection 輸入（SQLi）
   - 類路徑穿越輸入（Path Traversal）
   - 超過設定門檻的重複登入嘗試（Brute-force / Repeated Login）
   - XSS、命令注入與 SSRF 探測（ATT&CK T1190）
   - 掃描工具指紋（ATT&CK T1595）
3. **儀表板、匯出與評估**：以簡易儀表板呈現總請求數、可疑請求數、攻擊分類、熱門探測路徑與趨勢，支援 CSV 匯出；並以標記好的正常與攻擊測試集量測偵測率（Detection Rate）與誤報率（False Positive Rate），回報漏標情況。
   儀表板亦可查詢公開來源 IP 的國家代碼、ASN 與 Feodo Tracker 狀態，將符合條件的來源匯出為防火牆清單或 STIX 2.1。
4. **交付項目**：原始碼、YAML 範例設定檔、安裝與執行說明（`README.md`）、測試腳本與評估結果。

## 技術棧
- **語言**：Python 3.11+
- **Person 1（API Server & YAML）**：FastAPI, Uvicorn, PyYAML, Pydantic
- **Person 2（Logging & Detection）**：SQLite (`sqlite3`), `re`（正則表達式）
- **Person 3（Dashboard, Testing & Evaluation）**：Streamlit, pandas, pytest, httpx / requests

## 三人分工與模組邊界

### Person 1 — API Honeypot & YAML Configuration
- 讀取與解析 YAML 設定檔，動態註冊 FastAPI 路由（支援 `GET`、`POST` 等 HTTP methods、自訂狀態碼與固定回應）。
- 處理未定義路徑（catch-all fallback 回應與記錄）。
- 將每筆收到的請求資訊轉交給 Person 2 的紀錄與偵測模組。
- **交付**：僅修改 YAML 即可改變 API endpoint 行為的伺服器。

### Person 2 — Request Logging & Attack Detection
- 設計與維護 SQLite 資料表，儲存原始請求紀錄與偵測標籤。
- 實作上述七類規則式偵測，記錄命中的規則與告警說明。
- 提供查詢與統計介面（例如各 endpoint 請求數、可疑請求統計），供 Person 3 的儀表板與評估使用。
- **交付**：獨立的紀錄與偵測模組，能識別可疑行為並寫入資料庫。

### Person 3 — Dashboard, Testing & Evaluation
- 建置 Streamlit 儀表板（總請求、可疑請求、攻擊分類、熱門路徑、時間趨勢）與 CSV 匯出功能。
- 依選用的 YAML 客戶輪廓顯示相關告警、優先順序與處置建議。
- 撰寫自動化測試腳本與標記測試集（涵蓋正常請求與三類攻擊樣本）。
- 執行系統測試，計算偵測率（Recall / TPR）與誤報率（FPR），協助整合與最終展示。
- **交付**：儀表板、自動化測試/壓測腳本與偵測效能評估報告。

## 開發規範
- 介面先行：三人透過明確的函式介面與 SQLite schema 協作，避免互相阻塞。
- 測試驅動：所有偵測規則與 API 行為需有對應的 `pytest` 單元或整合測試。
- 程式碼保持簡潔、單一職責，不將敏感或暫存資料庫檔案（如 `*.db`）誤提交至版本庫。
- 相依套件版本需在 `pyproject.toml` 中明確釘選（pinned versions），確保三人與測試環境一致。
- `README.md` 需包含虛擬環境建立、`pip install -e .`（editable install）以及執行測試／啟動服務的共同開發須知。

---

## AI Coding Agent 強制遵守規則

> 以下三條規則適用於所有 AI Coding Agent（Copilot、Cursor、Antigravity 等）。
> **Agent 在每次任務結束前必須確認自己已遵守全部三條，否則任務視為未完成。**

### 規則一：模組所有權（Ownership）

每位組員的 Agent **只能修改自己負責的檔案**，跨越邊界前必須取得人工同意。

| 負責人 | 可自由修改的檔案／目錄 | 禁止未經同意修改 |
|---|---|---|
| **Person 1** | `honeypot/server.py`、`honeypot/config_loader.py`、`config/endpoints.yaml` | 其他所有模組 |
| **Person 2** | `honeypot/storage.py`、`honeypot/detector.py` | 其他所有模組 |
| **Person 3** | `dashboard/app.py`、`scripts/evaluate.py`、`scripts/labeled_requests.json`、`tests/` | 其他所有模組 |

**共用介面（`honeypot/models.py`）屬於全組共有**：任何 Agent 若需修改此檔案，必須在 commit message 加上 `[INTERFACE CHANGE]` 前綴，並通知其他兩位組員確認後才能合併。

### 規則二：資安紅線（Security）

以下禁令直接對應評分扣分項，**Agent 不得以任何理由違反**：

1. **SQLite 查詢必須使用參數化語法**（`?` 佔位符），嚴禁字串拼接 SQL。
   ```python
   # ✅ 正確
   conn.execute("SELECT * FROM requests WHERE client_ip = ?", (ip,))
   # ❌ 禁止
   conn.execute(f"SELECT * FROM requests WHERE client_ip = '{ip}'")
   ```

2. **YAML 載入必須使用 `yaml.safe_load()`**，嚴禁 `yaml.load()` 不帶 `Loader` 參數。

3. **Streamlit 嚴禁使用 `unsafe_allow_html=True`**，包含 `st.markdown(..., unsafe_allow_html=True)` 與 `st.write()` 夾帶 HTML。

4. **CSV 匯出必須過濾公式注入字元**：所有欄位值若以 `=`、`+`、`-`、`@` 開頭，必須在前方加上單引號 `'` 或移除該字元，防止 Excel 公式注入（CSV Injection）。

5. **嚴禁 hardcode 任何金鑰、密碼、Token**：敏感設定一律透過環境變數（`os.environ.get()`）或 `.env` 檔注入，`.env` 必須列入 `.gitignore`。

### 規則三：完成條件（Verification）

**Agent 每次修改任何 Python 或 YAML 檔案後，必須執行以下指令並確認全數通過，才能宣告任務完成：**

```bash
.venv/bin/python -m pytest tests/ -v
```

- 若有任何測試 FAIL 或 ERROR，Agent 必須先修復，不得直接結束任務。
- 若新功能沒有對應測試，Agent 必須補寫測試後再執行一次確認。
- `test_e2e_eval.py::test_e2e_evaluation_metrics` 要求偵測率 100%、誤報率 0%：若新增偵測規則導致此測試失敗，必須同步更新 `scripts/labeled_requests.json`。
