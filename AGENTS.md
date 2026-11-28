# AGENTS.md — YAML 設定驅動的 API 蜜罐：行為探測情資蒐集系統

## 專案概述
- **主題**：YAML 設定驅動的 API 蜜罐（行為探測情資蒐集系統）
- **組別**：第四組（3 人）
- **PoC 目標**：證明可透過 YAML 設定檔動態產生誘餌 API endpoint，擷取並分類可疑探測請求（不需修改 Python 程式碼即可調整 endpoint）。

## 核心功能與預期成果
1. **YAML Endpoint 生成器**：讀取 YAML（路徑、HTTP method、狀態碼、固定回應），動態建立誘餌 API（預設包含登入 `/login`、使用者資料 `/users`、管理頁面 `/admin`），並妥善處理未定義的 endpoint。
2. **請求紀錄與規則式偵測**：將每筆請求（時間戳、IP、路徑、HTTP method、query parameters、body/headers 等）存入 SQLite，統計各路徑探測次數，並標記三種攻擊模式：
   - 類 SQL Injection 輸入（SQLi）
   - 類路徑穿越輸入（Path Traversal）
   - 超過設定門檻的重複登入嘗試（Brute-force / Repeated Login）
3. **儀表板、匯出與評估**：以簡易儀表板呈現總請求數、可疑請求數、攻擊分類、熱門探測路徑與趨勢，支援 CSV 匯出；並以標記好的正常與攻擊測試集量測偵測率（Detection Rate）與誤報率（False Positive Rate），回報漏標情況。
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
- 實作三種規則式偵測：SQL Injection、Path Traversal、重複登入超過門檻。
- 提供查詢與統計介面（例如各 endpoint 請求數、可疑請求統計），供 Person 3 的儀表板與評估使用。
- **交付**：獨立的紀錄與偵測模組，能識別可疑行為並寫入資料庫。

### Person 3 — Dashboard, Testing & Evaluation
- 建置 Streamlit 儀表板（總請求、可疑請求、攻擊分類、熱門路徑、時間趨勢）與 CSV 匯出功能。
- 撰寫自動化測試腳本與標記測試集（涵蓋正常請求與三類攻擊樣本）。
- 執行系統測試，計算偵測率（Recall / TPR）與誤報率（FPR），協助整合與最終展示。
- **交付**：儀表板、自動化測試/壓測腳本與偵測效能評估報告。

## 開發規範
- 介面先行：三人透過明確的函式介面與 SQLite schema 協作，避免互相阻塞。
- 測試驅動：所有偵測規則與 API 行為需有對應的 `pytest` 單元或整合測試。
- 程式碼保持簡潔、單一職責，不將敏感或暫存資料庫檔案（如 `*.db`）誤提交至版本庫。
- 相依套件版本需在 `pyproject.toml` 中明確釘選（pinned versions），確保三人與測試環境一致。
- `README.md` 需包含虛擬環境建立、`pip install -e .`（editable install）以及執行測試／啟動服務的共同開發須知。
