# YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）

透過 YAML 設定檔動態產生誘餌 API endpoint，自動將每筆請求寫入 SQLite 並執行規則式攻擊偵測（SQL Injection、Path Traversal、Brute-force 重複登入），搭配 Streamlit 儀表板與 CSV 匯出呈現探測情資。

---

## 共同開發須知（團隊成員必讀）

### 1. 建立並啟用虛擬環境
請確保本機安裝 **Python 3.11+**（建議 3.12）：

```bash
python3 -m venv .venv
source .venv/bin/activate      # macOS / Linux
# .venv\Scripts\activate       # Windows (PowerShell)
```

### 2. Editable Install（釘選套件版本）
`pyproject.toml` 已將所有相依套件版本明確釘選（pinned versions），請使用 editable 模式安裝，確保修改 `honeypot/` 內的任何程式碼後不需重新安裝即可直接生效：

```bash
pip install --upgrade pip
pip install -e ".[dev]"
```

> 若使用 `uv`，也可執行：`uv pip install -e ".[dev]"`。

### 3. Git 協作規範
- `.gitignore` 已排除 `.venv/`、`*.db`、`data/*.db`、`data/*.csv` 等暫存與執行期檔案，**切勿強制提交資料庫檔案至版本庫**。
- 修改共用介面（`honeypot/models.py`）或新增套件時，請同步更新 `pyproject.toml` 並通知其他組員。

---

## 快速啟動與展示

### 1. 啟動 API 蜜罐伺服器
```bash
uvicorn honeypot.server:app --host 0.0.0.0 --port 8000 --reload
```
- 預設讀取 `config/endpoints.yaml`（包含 `POST /login`、`GET /users`、`GET /admin` 與未定義路徑 fallback）。
- **Client IP 與 `X-Forwarded-For`**：伺服器預設只信任真實連線來源 IP——`X-Forwarded-For` 是攻擊者可偽造的 header，若直接採用會被輪替假 IP 繞過 brute-force 偵測並汙染情資。**僅在反向代理（reverse proxy）後方部署時**才開啟：
  ```bash
  HONEYPOT_TRUST_XFF=1 uvicorn honeypot.server:app --port 8000
  ```
- 若要自訂設定檔或資料庫路徑，可透過環境變數指定：
  ```bash
  HONEYPOT_CONFIG=config/endpoints.yaml HONEYPOT_DB=data/honeypot.db uvicorn honeypot.server:app --port 8000
  ```
- **無須修改 Python 程式碼**：直接編輯 `config/endpoints.yaml` 新增或調整 `path`、`method`、`status_code`、`response`，重啟伺服器即可生效。

### 2. 啟動 Streamlit 儀表板
另開一個終端機（同樣啟用 `.venv`）：
```bash
streamlit run dashboard/app.py
```
儀表板提供總請求數、可疑請求數、攻擊分類、熱門探測路徑、時間趨勢圖，以及 **CSV 摘要匯出**。

### 3. 執行自動化測試與偵測效能評估
```bash
# 執行單元與端對端測試
pytest -v

# 執行標記測試集評估（輸出 Detection Rate / TPR 與 False Positive Rate / FPR）
python -m scripts.evaluate
```
若想將評估產生的模擬流量寫入儀表板檢視，請使用**獨立的資料庫檔案**（避免模擬攻擊流量混入正式情資）：
```bash
python -m scripts.evaluate --db data/eval.db
streamlit run dashboard/app.py   # 側邊欄將 DB 路徑改為 data/eval.db
```
評估腳本發送的每筆請求都帶有 `X-Eval-Case` header，可在儀表板的 headers 欄位中識別評估資料。

---

## 專案架構與三人分工

| 負責人 | 負責模組 | 職責說明 |
| :--- | :--- | :--- |
| **共用介面** | `honeypot/models.py`, `config/endpoints.yaml` | 定義 `RequestEvent`、`DetectionResult`、`HoneypotConfig` 與預設 YAML |
| **Person 1** | `honeypot/config_loader.py`, `honeypot/server.py`, `tests/test_api.py` | 解析 YAML、動態註冊 FastAPI 路由、處理未定義路徑並轉發請求 |
| **Person 2** | `honeypot/detector.py`, `honeypot/storage.py`, `tests/test_detector.py` | SQLite 儲存、三類攻擊規則偵測（SQLi / Path Traversal / Brute-force）與統計查詢 |
| **Person 3** | `dashboard/app.py`, `scripts/labeled_requests.json`, `scripts/evaluate.py`, `tests/test_e2e_eval.py` | Streamlit 儀表板、CSV 匯出、標記測試集與 TPR/FPR 評估 |
