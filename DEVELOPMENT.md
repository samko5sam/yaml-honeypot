# 開發者指南（Development Guide）

本文件說明本專案的本機開發環境建置、測試與評估流程、容器映像檔發布，以及團隊模組分工規範。一般使用與快速部署請參閱 [`README.md`](README.md)。

---

## 1. 開發環境建置

請確保本機安裝 **Python 3.11+**（建議 3.12）：

```bash
python3 -m venv .venv
source .venv/bin/activate      # macOS / Linux
# .venv\Scripts\activate       # Windows (PowerShell)
```

`pyproject.toml` 已將相依套件版本明確釘選（pinned versions），請使用 editable 模式安裝，確保修改 `honeypot/` 內的任何程式碼後不需重新安裝即可直接生效：

```bash
pip install --upgrade pip
pip install -e ".[dev]"
```

> 若使用 `uv`，也可執行：`uv pip install -e ".[dev]"`。

### Git 協作規範
- `.gitignore` 已排除 `.venv/`、`*.db`、`data/*.db`、`data/*.csv`、`.env` 等暫存與執行期檔案，**切勿強制提交資料庫檔案或環境變數檔至版本庫**。
- 修改共用介面（`honeypot/models.py`）或新增套件時，請同步更新 `pyproject.toml` 並通知其他組員。

---

## 2. 本機啟動與除錯

### 啟動 API 蜜罐伺服器（Hot Reload）
```bash
uvicorn honeypot.server:app --host 0.0.0.0 --port 8000 --reload
```
- 預設讀取 `config/endpoints.yaml`。
- 若要自訂設定檔或資料庫路徑，可透過環境變數指定：
  ```bash
  HONEYPOT_CONFIG=config/endpoints.yaml HONEYPOT_DB=data/honeypot.db uvicorn honeypot.server:app --port 8000
  ```
- **Client IP 與 `X-Forwarded-For`**：伺服器預設只信任真實連線來源 IP（`HONEYPOT_TRUST_XFF=0`），防止攻擊者偽造 header 繞過 brute-force 偵測。**僅在反向代理（reverse proxy）後方部署時**才設為 `1`：
  ```bash
  HONEYPOT_TRUST_XFF=1 uvicorn honeypot.server:app --port 8000
  ```

### 啟動 Streamlit 儀表板
另開一個終端機（同樣啟用 `.venv`）：
```bash
streamlit run dashboard/app.py
```

---

## 3. 自動化測試與偵測效能評估

```bash
# 執行單元與端對端測試
pytest -v

# 執行標記測試集評估（輸出 Detection Rate / TPR 與 False Positive Rate / FPR）
python -m scripts.evaluate
```

若想將評估產生的模擬流量寫入儀表板檢視，請使用**獨立的資料庫檔案**，避免模擬攻擊流量混入正式情資：

```bash
python -m scripts.evaluate --db data/eval.db
streamlit run dashboard/app.py   # 側邊欄將 DB 路徑改為 data/eval.db
```

評估腳本發送的每筆請求都帶有 `X-Eval-Case` header，可在儀表板的 headers 欄位中識別評估資料。

現有標記資料集評估 SQLi、路徑穿越與重複登入。四種新增偵測的 ATT&CK 對應由 `tests/test_detector.py` 驗證；客戶輪廓的 YAML 驗證與歷史告警篩選分別由 `tests/test_config.py` 和 `tests/test_dashboard.py` 涵蓋。

執行 `python -m pytest tests/test_intelligence.py -v` 可單獨驗證 IP 情資。測試使用暫存的合成資料檔，涵蓋 IPv4／IPv6 正規化、損壞或過期名單、時間戳處理、STIX 物件關聯及儀表板下載按鈕。本機資料檔的安裝與更新步驟見 [README 的來源 IP 情資與分享](README.md#來源-ip-情資與分享)。

---

## 4. 發布 Docker 映像檔至 GHCR

專案已設定 [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)，**僅在推送 `v*` 版號標籤時**（推送 `main` 不會觸發）自動執行 `pytest` 並建置雙架構（`linux/amd64`、`linux/arm64`）映像檔至 `ghcr.io/samko5sam/yaml-honeypot`：

```bash
git tag v0.1.0
git push origin v0.1.0
```

- 發布後若要讓部署主機免登入即可 `docker pull`，請至 GitHub Repo 右側 **Packages** 將該 package 的 Visibility 設為 **Public**。

---

## 5. 專案架構與模組分工

```text
.
├── config/endpoints.yaml        # 誘餌 API 路由、偵測門檻與選用的客戶輪廓
├── honeypot/                    # 蜜罐核心套件（FastAPI / 偵測 / SQLite）
│   └── intelligence.py          # 本機 IP 情資查詢、防火牆清單與 STIX 2.1 序列化
├── dashboard/app.py             # Streamlit 情資儀表板、明細篩選與下載
├── scripts/                     # 效能評估腳本與標記測試集
├── tests/                       # pytest 單元與端對端測試
├── Dockerfile                   # 容器映像檔定義
├── docker-compose.yml           # 本機 Docker Compose 配置
└── docker-compose.coolify.yml   # Coolify 部署專用 Compose 配置
```

| 負責人 | 負責模組 | 職責說明 |
| :--- | :--- | :--- |
| **共用介面** | `honeypot/models.py`, `config/endpoints.yaml` | 定義 `RequestEvent`、`DetectionResult`、`HoneypotConfig` 與預設 YAML |
| **Person 1** | `honeypot/config_loader.py`, `honeypot/server.py`, `tests/test_api.py` | 解析 YAML、動態註冊 FastAPI 路由、處理未定義路徑並轉發請求 |
| **Person 2** | `honeypot/detector.py`, `honeypot/storage.py`, `tests/test_detector.py` | SQLite 儲存、七類規則式偵測、四種新增類別的 ATT&CK 對應與依標籤篩選的統計查詢 |
| **Person 3** | `dashboard/app.py`, `scripts/labeled_requests.json`, `scripts/evaluate.py`, `tests/test_e2e_eval.py` | Streamlit 儀表板、依客戶輪廓顯示相關告警與處置優先順序、CSV 匯出、標記測試集與 TPR/FPR 評估 |
