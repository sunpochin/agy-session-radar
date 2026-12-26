<!-- 檔案用途：繁體中文專案說明、ELI5 解說與快速開始；所在層：根目錄；主要關聯：README.md、TECHNICAL.md。 -->
# AGY Session Radar

[![CI](https://github.com/sunpochin/agy-session-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/sunpochin/agy-session-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**以亞秒級確定性狀態機掃描、安全閘門平行續跑與 `O(1)` 背景自動封存，徹底消除 Antigravity 多視窗對話清查的 Token 暴衝與側邊欄堆積。**

[English](README.md) · [技術架構文件](TECHNICAL.md) · [Skill 規格](skills/resume-paused/SKILL.md)

## ELI5（白話說清楚解決什麼痛點）

以前同時開十幾個 Antigravity 專案視窗工作時，如果問 AI：「幫我看看有哪些對話斷掉或還沒跑完？幫我繼續跑！」AI 得像盲人摸象一樣，一間一間打開對話紀錄翻找，來回跑 35 輪、花掉 **13.5 分鐘**、燒掉 **512 萬顆累計輸入 Tokens**。而且長對話自動交棒（Handoff）後，左邊清單還會留下一大堆已經退休的「舊對話空殼」。

**AGY Session Radar** 就像裝了一台「機場塔台雷達」加上「自動收碗機器人」：
1. **塔台雷達（`resume_paused.py`）**：不用 AI 慢慢翻紀錄，直接用零依賴 Python 確定性腳本在 **0.1 秒（0 探索 Token）** 內掃完全部專案、折疊交棒家譜，精準分出「真的中途斷線該續跑」與「停在安全閘門／選擇題等人類拍板（絕不亂動）」的對話，再一口氣平行派發續跑。
2. **自動收碗機器人（`auto_archive_hook.py`）**：平常每次對話結束只花不到 **1 毫秒**做單檔檢查；一旦發現舊對話已經交棒給新對話，就在背景靜默等舊對話停穩（`IDLE`）後自動封存，保持左側清單永遠乾淨。

## 實測效能對比

| 指標 | 傳統多輪 LLM 翻查 | AGY Session Radar | 改善幅度 |
| --- | --- | --- | --- |
| 全域清查耗時 | ~13.5 分鐘（810 秒） | **~0.1 秒（102–295 ms）** | **快 ~8,000 倍** |
| 探索所需 LLM 輪數 | ~35 輪工具呼叫 | **1 次指令呼叫（0 輪 LLM 翻找）** | **減少 35 倍輪數** |
| 累計探索輸入 Tokens | ~512 萬 input tokens | **0 探索 tokens**（輸出 < 2 KB 摘要） | **接近 100% 消除** |
| 已交棒舊父對話清理 | 人工逐筆封存 | **`< 1 ms` `Stop` / `SessionStart` 自動背景封存** | 側邊欄零堆積 |

## 30 秒離線體驗（免安裝外部套件、免啟動 Antigravity）

僅需 Python 3.9+ 標準函式庫，無任何第三方依賴：

```sh
git clone https://github.com/sunpochin/agy-session-radar.git
cd agy-session-radar
python3 scripts/demo.py
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## 安裝方式

```sh
# 推薦：安裝為 Antigravity 原生插件（自動啟用 Skill + Stop/SessionStart 自動封存 Hook）
./scripts/install.sh --plugin

# 或：僅安裝為獨立全域 Skill
./scripts/install.sh --standalone
```

## BLOCKED_GATE「繼續修」跨廠商複審與配額降級

<!-- 保持 BLOCKED_GATE 預設不受批次 --resume 影響；只有在使用者明確下達「繼續修」或加掛 --cross-vendor-review 時才注入跨廠商複審與降級提示。 -->
當對話停在 `BLOCKED_GATE`（例如審查輪數上限、待擁有者裁決）且使用者明確授權**「繼續修」**時，可加上 `--cross-vendor-review`（或於 `--prompt` 包含正向未遭否定之 `繼續修` / `再修` / `接著修` / `continue fix` / `keep fixing` / `重審` / `re-review` / `跨廠商` / `cross-vendor`）：

1. 修完後優先請**另一家公司**的模型做唯讀複審（例如預設 Gemini 開發時優先找 OpenAI GPT `codex exec`，其次 Anthropic Claude `claude -p --permission-mode plan`）。
2. 若複審模型遇到配額或速率限制（`429` / `quota` / `rate limit`）或 CLI 不可用，自動依序降級為：次順位跨廠商模型 → 同廠商其他層級模型 → **乾淨上下文自身模型**（零歷史 `research` subagent）。

詳細設計決策、時間複雜度推導與排除方案請見 [TECHNICAL.md](TECHNICAL.md)。

MIT © 2026 sunpochin.
