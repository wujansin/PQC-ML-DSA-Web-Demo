# PQC ML-DSA Demo

瀏覽器端示範網頁：展示 **FIPS 204 ML-DSA** 相關的**金鑰長度**、**簽章／驗證流程**與 **Hex / 0xAB** 顯示格式。適合教學或介面原型，**不應**當作正式密碼學用途。

## 功能摘要

| 功能 | 說明 |
|------|------|
| **密碼長度** | 下拉選單：`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87` |
| **顯示格式** | `Hex格式`（連續 hex）或 `0xAB 格式`（逗號分隔，每 16 byte 一行、行尾逗號） |
| **Generate Key** | 產生對應長度的 Public / Private Key 位元組（示範用亂數），並顯示**金鑰長度** |
| **Sign** | 依 `Message`、`CyberText`（空則視為 `NULL`）產生 Signature；每次簽章含 **32 bytes 隨機 nonce**，相同輸入每次結果不同 |
| **Verify** | 比對 Signature 與目前輸入是否一致（會從簽章讀回 nonce） |
| **複製** | Public Key、Private Key、Signature 一鍵複製 |

## 金鑰／簽章長度（FIPS 204 ML-DSA，bytes）

與常見標準表（如 liboqs）一致之**編碼長度**：

| 參數組 | Public Key | Private Key | Signature |
|--------|------------|-------------|-----------|
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

## 執行方式

本專案為靜態檔案（`index.html`、`style.css`、`app.js`），需透過 **HTTP** 開啟（避免部分瀏覽器對 `file://` 限制）。

### 方式一：Python 內建伺服器

```bash
cd ML-DSA-Web
python -m http.server 8080
```

瀏覽器開啟：<http://localhost:8080>

### 方式二：其他靜態伺服器

任一可服務目前目錄的工具皆可（例如 `npx serve`、`VS Code Live Server` 等）。

## 檔案結構

```
ML-DSA-Web/
├── index.html    # 頁面結構
├── style.css     # 樣式
├── app.js        # 邏輯（產生、簽章、驗證、複製）
└── README.md     # 本說明
```

## 重要免責聲明

1. **本專案並未實作真正的 ML-DSA（Module-Lattice-Based Digital Signature Algorithm）演算法**。Public / Private Key 為 `crypto.getRandomValues` 產生、長度符合標準的**示範資料**。
2. **簽章／驗證**為示範用流程（雜湊展開 + 隨機 nonce），**不具** NIST ML-DSA 之不可偽造性與標準互通性。
3. 請勿用於生產環境、真實身分鑑別或法遵場景。正式需求請使用經驗證的密碼程式庫（如 liboqs、BoringSSL/OpenSSL 之 ML-DSA 等）。

## 瀏覽器需求

- 支援 **Web Crypto API**（`crypto.subtle.digest`、`crypto.getRandomValues`）
- 支援 **Clipboard API**（複製；失敗時會嘗試 `document.execCommand('copy')`）

## 授權

若未另行標示，請依專案擁有者之意願使用；示範程式碼可自由修改學習。
