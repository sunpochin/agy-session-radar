<!-- 檔案用途：繁體中文專案說明、ELI5 解說與快速開始；所在層：根目錄；主要關聯：README.md、TECHNICAL.md。 -->
# Antigravity Session Radar

[![CI](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**以亞秒級確定性狀態機掃描、安全閘門平行續跑與 `O(1)` 背景自動封存，徹底消除 Antigravity 多視窗對話清查的 Token 暴衝與側邊欄堆積。**

[English](README.md) · [技術架構文件](TECHNICAL.md) · [Skill 規格](skills/resume-paused/SKILL.md)

## ELI5（白話說清楚解決什麼痛點）

以前同時開十幾個 Antigravity 專案視窗工作時，如果問 AI：「幫我看看有哪些對話斷掉或還沒跑完？幫我繼續跑！」AI 得像盲人摸象一樣，一間一間打開對話紀錄翻找，來回跑 35 輪、花掉 **13.5 分鐘**、燒掉 **512 萬顆累計輸入 Tokens**。而且長對話自動交棒（Handoff）後，左邊清單還會留下一大堆已經退休的「舊對話空殼」。

**Antigravity Session Radar** 就像裝了一台「機場塔台雷達」加上「自動收碗機器人」：
1. **塔台雷達（`resume_paused.py`）**：不用 AI 慢慢翻紀錄，直接用零依賴 Python 確定性腳本在 **0.1 秒（0 探索 Token）** 內掃完全部專案、折疊交棒家譜，精準分出「真的中途斷線該續跑」與「停在安全閘門／選擇題等人類拍板（絕不亂動）」的對話，再一口氣平行派發續跑。
2. **自動收碗機器人（`auto_archive_hook.py`）**：平常每次對話結束只花不到 **1 毫秒**做單檔檢查；一旦發現舊對話已經交棒給新對話，就在背景靜默等舊對話停穩（`IDLE`）後自動封存，保持左側清單永遠乾淨。

## 實測效能對比

| 指標 | 傳統多輪 LLM 翻查 | Antigravity Session Radar | 改善幅度 |
| --- | --- | --- | --- |
| 全域清查耗時 | ~13.5 分鐘（810 秒） | **~0.1 秒（102–295 ms）** | **快 ~8,000 倍** |
| 探索所需 LLM 輪數 | ~35 輪工具呼叫 | **1 次指令呼叫（0 輪 LLM 翻找）** | **減少 35 倍輪數** |
| 累計探索輸入 Tokens | ~512 萬 input tokens | **0 探索 tokens**（輸出 < 2 KB 摘要） | **接近 100% 消除** |
| 已交棒舊父對話清理 | 人工逐筆封存 | **`< 1 ms` `Stop` / `SessionStart` 自動背景封存** | 側邊欄零堆積 |

## 30 秒離線體驗（免安裝外部套件、免啟動 Antigravity）

僅需 Python 3.9+ 標準函式庫，無任何第三方依賴：

```sh
git clone https://github.com/sunpochin/antigravity-session-radar.git
cd antigravity-session-radar
python3 scripts/demo.py
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## 安裝方式

```sh
# 推薦：安裝為 Antigravity 原生插件（自動啟用 Skill + Stop/SessionStart 自動封存 Hook）
# 為維持既有已安裝 Hook 相容，本機安裝目錄維持 ~/.gemini/config/plugins/agy-session-radar
./scripts/install.sh --plugin

# 或：僅安裝為獨立全域 Skill
./scripts/install.sh --standalone
```

## 職責邊界與 `BLOCKED_GATE` 續跑

<!-- 為避免跨 repo 規則漂移，詳細的跨廠商 PR 審查、配額降級與合併閘門統一收斂於 sunpochin/reviewlatch 作為單一真相來源（SSOT）。 -->
本工具專注於 **Antigravity 多視窗會話探索、安全平行續跑與 `O(1)` 自動封存**。`BLOCKED_GATE` 預設仍受保護，不被批次 `--resume` 誤觸；只有在使用者明確指定 `--cid <id>` 並授權繼續修（例如 `--cross-vendor-review` 或正向未遭否定之 `繼續修`）時，`resume_paused.py` 才會附加精簡續跑提示。

PR 交付門閂、跨廠商審查輪次、收據信任與配額降級規則請統一參閱單一真相來源（SSOT）：[`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch)。

## 配套生態系（3 層 Agent 可靠度套件）

| 層級 | 儲存庫 | 職責 |
| --- | --- | --- |
| 1. 行為方法論 | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | 5 套可攜式驗證手冊（`awm-*`），涵蓋專案接手、除錯、審查證據、前端檢視與外部 skill 安全檢查 |
| 2. 會話連續性 | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | 亞秒級對話探索、安全平行續跑與 `O(1)` 自動封存（本專案） |
| 3. 交付強制門閂 | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR 門閂、唯讀 `audit-history`、合併 SHA 鎖定與跨廠商審查規則 SSOT |

詳細設計決策、時間複雜度推導與排除方案請見 [TECHNICAL.md](TECHNICAL.md)。

MIT © 2026 sunpochin.
