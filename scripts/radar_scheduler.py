#!/usr/bin/env python3
"""
檔案用途：提供確定性續跑優先序排程（Priority Ordering）、單批上限截斷（--max-resume）與單調時鐘啟動節流（--max-workers / --stagger-ms）。
設計邊界：僅依賴 Python 3.9+ 標準函式庫；將排程與節流邏輯獨立於 resume_paused.py 之外，降低多分支並行開發的合併衝突風險。
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
import math
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

T = TypeVar("T")

DEFAULT_MAX_RESUME = 0
DEFAULT_MAX_WORKERS = 6
MIN_MAX_WORKERS = 1
MAX_MAX_WORKERS = 16
DEFAULT_STAGGER_MS = 0.0
# 限制單次啟動間隔上限為 5 分鐘，防止極大有限浮點數通過 isfinite 後於 time.sleep 觸發 C PyTime_t OverflowError 或長時間卡死
MAX_STAGGER_MS = 300_000.0
MAX_RESUME_CAP_REASON = "MAX_RESUME_CAP"

# 優先序依據修復急迫度與狀態風險由高至低排列：
# 1. PAUSED_PENDING_RELAY：交棒交易中斷在半途，最優先補完以免殘留未收斂之接力狀態。
# 2. PAUSED_INTERRUPTED：已執行工具或半途斷線，可能持有未收尾的工作區上下文。
# 3. PAUSED_UNSTARTED：已建立但尚未執行任何步數（planner_count == 0）。
# 4. WAITING_USER：僅於操作者顯式 --include-waiting 或 --cid 納入時排在 PAUSED_* 之後。
# 5. BLOCKED_GATE：僅於操作者顯式 --cid 指定時納入，排在所有一般待續跑狀態之後。
RESUME_PRIORITY_RANK: Dict[str, int] = {
    "PAUSED_PENDING_RELAY": 0,
    "PAUSED_INTERRUPTED": 1,
    "PAUSED_UNSTARTED": 2,
    "WAITING_USER": 3,
    "BLOCKED_GATE": 4,
    "DONE": 5,
    "RUNNING": 6,
}
UNKNOWN_PRIORITY_RANK = 99

_STRICT_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]+$")


class ScheduleConfigError(ValueError):
    """CLI 或排程設定參數不合法時拋出，對應 exit code 2 (INVALID_ARGS)。"""


@dataclass(frozen=True)
class ResumeScheduleConfig:
    max_resume: int = DEFAULT_MAX_RESUME
    max_workers: int = DEFAULT_MAX_WORKERS
    stagger_ms: float = DEFAULT_STAGGER_MS


def _parse_strict_int(raw: Any, flag_name: str) -> int:
    # Python 中 isinstance(True, int) 為真，且 int() 會接受非 ASCII 數字字元，故顯式阻擋 bool 並限制純 ASCII 整數
    if isinstance(raw, bool):
        raise ScheduleConfigError(f"{flag_name} must be an integer.")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if _STRICT_ASCII_INT_RE.fullmatch(text):
            return int(text)
    raise ScheduleConfigError(f"{flag_name} must be an integer.")


def _parse_stagger_ms(raw: Any) -> float:
    if isinstance(raw, bool):
        raise ScheduleConfigError("--stagger-ms must be a finite number >= 0.")
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ScheduleConfigError("--stagger-ms must be a finite number >= 0.")
        raw_val: Any = text
    elif isinstance(raw, (int, float)):
        raw_val = raw
    else:
        raise ScheduleConfigError("--stagger-ms must be a finite number >= 0.")

    try:
        val = float(raw_val)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ScheduleConfigError("--stagger-ms must be a finite number >= 0.") from exc

    if not math.isfinite(val) or val < 0.0 or val > MAX_STAGGER_MS:
        raise ScheduleConfigError(
            f"--stagger-ms must be a finite number between 0 and {int(MAX_STAGGER_MS)}."
        )
    # 將 -0.0 正規化為 0.0，避免下游輸出或比較出現負零符號差異
    return 0.0 if val == 0.0 else val


def clamp_max_workers(value: Any) -> int:
    """將 worker 數量限制在 1..16 之間，避免 0 執行緒死鎖或過量執行緒塞爆本機 RPC。"""
    parsed = _parse_strict_int(value, "--max-workers")
    if parsed < MIN_MAX_WORKERS:
        return MIN_MAX_WORKERS
    if parsed > MAX_MAX_WORKERS:
        return MAX_MAX_WORKERS
    return parsed


def parse_schedule_config(
    *,
    max_resume: Any = DEFAULT_MAX_RESUME,
    max_workers: Any = DEFAULT_MAX_WORKERS,
    stagger_ms: Any = DEFAULT_STAGGER_MS,
) -> ResumeScheduleConfig:
    """於發起任何本機 RPC 前先完成參數驗證，確保離線環境遇到非法參數也能立即以 exit code 2 fail-closed。"""
    parsed_max_resume = _parse_strict_int(max_resume, "--max-resume")
    if parsed_max_resume < 0:
        raise ScheduleConfigError("--max-resume must be an integer >= 0 (0 = unlimited).")
    parsed_workers = clamp_max_workers(max_workers)
    parsed_stagger = _parse_stagger_ms(stagger_ms)
    return ResumeScheduleConfig(
        max_resume=parsed_max_resume,
        max_workers=parsed_workers,
        stagger_ms=parsed_stagger,
    )


def _safe_update_epoch(item: Any) -> float:
    # 若 update_epoch 夾帶 NaN 或 ±inf，直接取負號放入排序鍵會破壞 Python Timsort 全序性質，故統一清洗為 0.0
    raw = getattr(item, "update_epoch", 0.0)
    if isinstance(raw, bool):
        return 0.0
    try:
        num = float(raw if raw is not None else 0.0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return num if math.isfinite(num) else 0.0


def _attr_str(obj: Any, name: str) -> str:
    # 缺漏欄位或顯式 None 統一轉為空字串，避免於錯誤回報或略過清單輸出字面字串 'None'
    val = getattr(obj, name, "")
    return "" if val is None else str(val)


def resume_priority_key(item: Any) -> Tuple[int, float, str]:
    """回傳確定性排序鍵：(狀態優先序升冪, -update_epoch 即新到舊, cid 字典序升冪)。"""
    category = _attr_str(item, "category")
    rank = RESUME_PRIORITY_RANK.get(category, UNKNOWN_PRIORITY_RANK)
    epoch = _safe_update_epoch(item)
    cid = _attr_str(item, "cid")
    return (rank, -epoch, cid)


def order_resume_targets(targets: Sequence[T]) -> List[T]:
    """依確定性優先序排列續跑目標，不受輸入掃描順序或雜湊表迭代順序影響。"""
    return sorted(targets, key=resume_priority_key)


def apply_max_resume_cap(
    targets: Sequence[T],
    max_resume: Any = DEFAULT_MAX_RESUME,
) -> Tuple[List[T], List[Dict[str, Any]]]:
    """
    於 worktree 衝突過濾之後套用單批續跑上限（0 代表不限）：
    必須在 detect_worktree_collisions 之後執行，否則同目錄多筆待續跑目標若先被截斷為 1 筆，會繞過 CONFLICT_SHARED_WORKTREE 防護，
    且被 CONFLICT_RUNNING_WORKTREE 擋下的目標也不應白白消耗有效續跑配額。
    """
    cap = _parse_strict_int(max_resume, "--max-resume")
    if cap < 0:
        raise ScheduleConfigError("--max-resume must be an integer >= 0 (0 = unlimited).")

    ordered = order_resume_targets(targets)
    if cap == 0 or len(ordered) <= cap:
        return list(ordered), []

    kept = list(ordered[:cap])
    skipped: List[Dict[str, Any]] = []
    for it in ordered[cap:]:
        skipped.append(
            {
                "cid": _attr_str(it, "cid"),
                "title": _attr_str(it, "title"),
                "project": _attr_str(it, "project_name"),
                "workspace_path": _attr_str(it, "workspace_path"),
                "category": _attr_str(it, "category"),
                "skipped_reason": MAX_RESUME_CAP_REASON,
                "reason": f"已達單批續跑上限 (--max-resume {cap})，依優先序留待下一批續跑",
            }
        )
    return kept, skipped


def execute_scheduled_dispatches(
    targets: Sequence[T],
    dispatch_fn: Callable[[T], Dict[str, Any]],
    *,
    max_workers: Any = DEFAULT_MAX_WORKERS,
    stagger_ms: Any = DEFAULT_STAGGER_MS,
    dry_run: bool = False,
    clock_fn: Optional[Callable[[], float]] = None,
    sleep_fn: Optional[Callable[[float], None]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    以受限併發池與單調時鐘間隔派發續跑任務：
    1. 延遲於函式執行期才解析預設 time.monotonic / time.sleep，讓單元測試對 time.sleep 的動態 patch 能確實生效。
    2. 先取得 BoundedSemaphore 槽位再計算 stagger 並 submit，防止前一波多個慢任務同時完成時，佇列中的下一波任務在 0ms 內同時爆發。
    3. --dry-run 強制將等待間隔歸零（0 sleep），確保預覽模式零延遲。
    4. 所有任務在背景平行執行，最終依優先序提交順序收集結果，確保輸出順序可重現。
    """
    workers = clamp_max_workers(max_workers)
    valid_stagger_ms = _parse_stagger_ms(stagger_ms)
    if not targets:
        return [], []

    active_clock = time.monotonic if clock_fn is None else clock_fn
    active_sleep = time.sleep if sleep_fn is None else sleep_fn
    effective_workers = min(workers, len(targets))
    interval_sec = 0.0 if dry_run else (valid_stagger_ms / 1000.0)

    slot_sem = threading.BoundedSemaphore(effective_workers)
    submitted: List[Tuple[T, Future]] = []
    next_launch_at: Optional[float] = None

    def _run_with_slot(item: T) -> Dict[str, Any]:
        try:
            return dispatch_fn(item)
        finally:
            slot_sem.release()

    with ThreadPoolExecutor(max_workers=effective_workers) as pool:
        for it in targets:
            slot_sem.acquire()
            handed_off = False
            try:
                if interval_sec > 0.0:
                    now = active_clock()
                    if next_launch_at is not None:
                        delay = next_launch_at - now
                        if delay > 0.0:
                            active_sleep(delay)
                            now = active_clock()
                    next_launch_at = now + interval_sec
                fut = pool.submit(_run_with_slot, it)
                handed_off = True
                submitted.append((it, fut))
            finally:
                # 若 sleep_fn 或 pool.submit 拋出例外，必須釋放已取得的槽位以免造成後續死鎖
                if not handed_off:
                    slot_sem.release()

        results: List[Dict[str, Any]] = []
        lock_skipped: List[Dict[str, Any]] = []
        for it, fut in submitted:
            try:
                outcome = fut.result()
                if isinstance(outcome, dict) and outcome.get("_skipped"):
                    cleaned = dict(outcome)
                    cleaned.pop("_skipped", None)
                    lock_skipped.append(cleaned)
                else:
                    results.append(outcome)
            except Exception as exc:
                results.append(
                    {
                        "ok": False,
                        "source_cid": _attr_str(it, "cid"),
                        "title": _attr_str(it, "title"),
                        "project": _attr_str(it, "project_name"),
                        "error": str(exc),
                    }
                )
    return results, lock_skipped
