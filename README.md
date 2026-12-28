# Threshold Raccoon Lab

**後量子門檻簽章之實作重現、正確性改善與效能分析**

高等密碼學期末專題｜CHUN-HSIEN CHEN

## 研究目標與原始文獻

重現 Threshold Raccoon 的三輪後量子門檻簽章協定，以 2-of-3 為主要情境，定位公開 C 實作的工程正確性問題，並在保留原始安全參數及範數檢查的前提下驗證修正效果。

- Paper: del Pino et al., *Threshold Raccoon: Practical Threshold Signatures from Standard Lattice Assumptions*, EUROCRYPT 2024, DOI: https://doi.org/10.1007/978-3-031-58723-8_8 ; full version https://eprint.iacr.org/2024/184
- Upstream: https://github.com/masksign/ec24-thrc
- Upstream commit: `8ef114a100e35feec69ca1121f168eef1dba0aca`

## 架構與貢獻

`Trusted Dealer KeyGen → Round 1 commitment / row mask → Round 2 reveal / authentication → Round 3 response / column mask → Combine → Verify`

原作者提供核心密碼學協定、格基運算及原始測試程式。專題新增：

1. Combine fail-fast 與序列化前後診斷（`test_thrc.c`）。
2. 位元組邊界修正（`thrc_serial.c`）：lazy loading，保留格式並檢查最短輸入。
3. Round 3 模數正規化（`thrc_core.c`）：以 canonical representative 保持模 q 等價，保留安全上限。
4. 同輸入配對測試、截斷與過短資料測試、自訂參與者與訊息、同一金鑰下多組簽章（`lab/samekey.c`）。
5. 自動化分析、獨立正式效能測試、本機 Streamlit 介面。

## 環境與執行

實測：WSL2 Ubuntu 26.04.1 LTS、Intel Core i7-14650HX、x86_64/AVX2、GCC 15.2.0。需可用 GCC、Make、Python 3。以下在 repo 根目錄執行；僅使用測試資料。

```bash
sudo apt update
sudo apt install -y build-essential git python3 python3-venv python3-pip
cd ec24-thrc
make -B
./xtest 2 2 3
THRC_LAB_ACT='1,3' THRC_LAB_MSG='Demo only' ./xtest 2 2 3
```

預期 `DIAG combine/pre/decode/post=PASS` 及 `Verify OK.`；不應只依 exit code 判定成功。自訂訊息測試亦應有 `NEG message=PASS`、`NEG signature=PASS`（表示竄改被拒絕）。門檻不足 `./xtest 1 2 3` 或重複編號 `THRC_LAB_ACT='1,1' ./xtest 2 2 3` 應拒絕。這是輸入檢查，非偽造安全性證明。

同金鑰測試（仍在 `ec24-thrc`）：

```bash
sources=()
for f in *.c util/*.c; do
  if [ "$f" != test_thrc.c ] && [ -f "$f" ]; then sources+=("$f"); fi
done
gcc -Wall -Wextra -Ofast -DRACC_AVX2 -march=native -I. -Iinc lab/samekey.c "${sources[@]}" -lm -o lab/xtest_samekey
./lab/xtest_samekey 'Demo only'
```

預期 `PASS: 40`、`FAIL: 0`，四種合法組合各 10 次；訊息、簽章與錯誤公鑰的負向驗證皆拒絕。請勿公開 xtest 印出的 RNG seed。

從 repo 根目錄啟動 GUI：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run gui/threshold_raccoon_lab.py --server.address 127.0.0.1 --server.port 8501 --server.headless true
```

瀏覽 http://127.0.0.1:8501 。單次簽章頁每次重新 KeyGen，同金鑰測試頁才在同一主要金鑰下進行 40 次測試。

## 實驗結果（不同批次分開解讀）

| 實驗 | 結果 |
|---|---|
| 原始基準 V0 | 127/150（84.67%） |
| 解碼器同輸入配對 | 127/142 → 142/142，恢復 15 次、退化 0 次 |
| Round 3 同輸入配對 | 149/150 → 150/150，恢復 1 次、退化 0 次 |
| V8 整合回歸 | 300/300，600 次負向解碼測試皆拒絕 |
| V10 同金鑰 | 40/40，120 次負向驗章測試皆拒絕 |
| 正式效能測試 | 原始 127/150；修正 150/150，另排除 30 次暖機 |

正式修正版本 2/2/3：Round 1 平均 4.9930 ms、Round 2 0.0644 ms、Round 3 0.1959 ms（每人），Verify 0.2346 ms（完整單次）。平均簽章 12,688.23 B、公鑰 3,856 B、每人貢獻資料 40,832 B。正式資料與 GUI 的 V0/V8 初步圖表不同，請勿混用。

## 檔案與可重現性

- `ec24-thrc/`：從固定 upstream commit 匯出的原始檔案，覆蓋本機已驗證的 V9/V10 修改；保留上游授權和著作權標示。
- `patches/`：本機 diff，便於檢查個人修改。V8 核心及 serializer 保留於 `backup/v8_final/`，與正式測量版本的 SHA-256 比對。
- `analysis/`：實測 CSV、圖表與分析腳本。`results/` 為經篩選之原始 V0/V8 日誌，可使用 `python analysis/analyze.py` 重做初步統計。
- `evidence/`：上傳之實測資料，含正式 300 筆數據、摘要、環境、分析與正式圖表；公開環境資料遮蔽主機名稱。
- `gui/`：本機展示介面。
- `docs/report.pdf`：10 頁技術報告；`docs/video_script.md`：五分鐘錄影講稿。

正式效能重現：執行 `bash reproduce_formal.sh`，腳本另建一個臨時目錄、下載固定 upstream commit、複製 V8 核心及 serializer，並用原始 test_thrc.c 做兩版交替測量。需要網路與 Git；輸出路徑見終端機。不要將測試結果誤認為原本的 2026/12/29 數據。此打包後的重現腳本未在 WSL 上驗證，若遇錯誤請保留原本實驗證據。

## 安全與限制

僅研究原型：同一程序模擬簽章者，非實際多方冷錢包、非 DKG；無真實資產或私鑰；沒有完整側通道、常數時間或模糊測試；有限樣本 100% 不等於永遠不失敗，也不表示重新證明協定安全性。效能受 WSL 排程、頻率、背景負載及成功樣本選擇偏差影響。通訊數據是序列化貢獻大小，不是實際網路流量。原始論文為 conference paper，課程認定由教師決定。

## 學術倫理及繳交

原始程式及協定由原作者開發，原授權及 notices 保留。學生負責在本機實施及驗證，ChatGPT 協助程式修改、實驗腳本、文件及介面草擬。不得上傳真實私鑰、API Key、密碼或 RNG seed。公開前確認原始碼及第三方授權允許此種發布方式；如有需要採私人 repo 並授權老師。

- 技術報告：[PDF](docs/report.pdf)
- 成果影片：**[待填：實際上傳且教師可觀看的影片 URL]**
- GitHub Repo：**[待填：實際 GitHub URL]**
