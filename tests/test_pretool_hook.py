"""檔案用途：驗證 scripts/radar_pretool_hook.py 的極窄攔截規則、白名單、逃生門、fail-open 邊界與 hooks.json 契約。
所在層：tests/；主要關聯：scripts/radar_pretool_hook.py、hooks.json、scripts/install.sh。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
HOOK_SCRIPT = SCRIPTS_DIR / "radar_pretool_hook.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import radar_pretool_hook  # noqa: E402

# 全數採用虛構合成 UUID 與路徑，嚴禁寫入真實本機資料。
SYN_CID_A = "11111111-1111-4111-8111-111111111111"
SYN_CID_B = "22222222-2222-4222-8222-222222222222"


class PretoolBulkScanGuardTest(unittest.TestCase):
    def test_allows_ordinary_and_allowlisted_commands(self) -> None:
        cases = [
            ("git status -sb", "/workspace/demo-app"),
            ("python3 -m unittest discover -s tests", "/workspace/demo-app"),
            (
                f"grep invoke_subagent /home/dev/.gemini/antigravity/brain/{SYN_CID_A}/.system_generated/logs/transcript.jsonl",
                "/workspace/demo-app",
            ),
            (
                "cat /home/dev/.gemini/antigravity/brain/current/transcript_full.jsonl | head -n 5",
                "/workspace/demo-app",
            ),
            (
                "python3 /home/dev/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan",
                "/workspace/demo-app",
            ),
            (
                "find /home/dev/.gemini/antigravity/brain -name transcript.jsonl",
                "/workspace/agy-session-radar",
            ),
            (
                "ls /home/dev/.antigravity-anchors/.relays",
                "/workspace/radar-worktrees/dev-branch",
            ),
            (
                "ls /home/dev/.antigravity-anchors/.bindings",
                "/workspace/antigravity-compaction-guard",
            ),
            (
                "python3 /home/dev/work/scratch/analyze_history.py",
                "/workspace/demo-app",
            ),
            (
                "AGY_ALLOW_RAW_TRANSCRIPT_SCAN=1 find /home/dev/.gemini/antigravity/brain -name transcript.jsonl",
                "/workspace/demo-app",
            ),
            (
                "",
                "/workspace/demo-app",
            ),
        ]
        for command, cwd in cases:
            with self.subTest(command=command, cwd=cwd):
                decision, _ = radar_pretool_hook.evaluate_pretool_command(
                    command, cwd=cwd, env={}
                )
                self.assertEqual(decision, "allow")

    def test_allows_via_escape_env_var(self) -> None:
        decision, reason = radar_pretool_hook.evaluate_pretool_command(
            "cat /home/dev/.gemini/antigravity/brain/*/transcript.jsonl",
            cwd="/workspace/demo-app",
            env={"AGY_ALLOW_RAW_TRANSCRIPT_SCAN": "1"},
        )
        self.assertEqual(decision, "allow")
        self.assertEqual(reason, "escape_or_empty")

    def test_denies_bulk_transcript_scans(self) -> None:
        cases = [
            "ls /home/dev/.gemini/antigravity/brain/*/.system_generated/logs/transcript.jsonl",
            "cat brain/*/transcript.jsonl",
            "find /home/dev/.gemini/antigravity/brain -name transcript.jsonl",
            "rg -l error /home/dev/.gemini/antigravity/brain -g transcript.jsonl",
            "python3 -c \"from pathlib import Path; list(Path('.').rglob('transcript.jsonl'))\"",
        ]
        for command in cases:
            with self.subTest(command=command):
                decision, reason = radar_pretool_hook.evaluate_pretool_command(
                    command, cwd="/workspace/demo-app", env={}
                )
                self.assertEqual(decision, "deny")
                self.assertEqual(reason, "bulk_transcript_scan")

    def test_denies_multi_cid_transcript_scans(self) -> None:
        command = (
            f"grep error /home/dev/logs/{SYN_CID_A}/transcript.jsonl "
            f"/home/dev/logs/{SYN_CID_B}/transcript.jsonl"
        )
        decision, reason = radar_pretool_hook.evaluate_pretool_command(
            command, cwd="/workspace/demo-app", env={}
        )
        self.assertEqual(decision, "deny")
        self.assertEqual(reason, "multi_cid_transcript_scan")

    def test_allows_duplicate_same_cid_transcript_reference(self) -> None:
        command = (
            f"grep foo /home/dev/logs/{SYN_CID_A}/transcript.jsonl && "
            f"grep bar /home/dev/logs/{SYN_CID_A.upper()}/transcript.jsonl"
        )
        decision, reason = radar_pretool_hook.evaluate_pretool_command(
            command, cwd="/workspace/demo-app", env={}
        )
        self.assertEqual(decision, "allow")
        self.assertEqual(reason, "single_cid_or_contextual_transcript")

    def test_denies_raw_anchor_relay_scans(self) -> None:
        for subdir in (".relays", ".bindings", ".operations", ".ops"):
            command = f"ls /home/dev/.antigravity-anchors/{subdir}"
            with self.subTest(subdir=subdir):
                decision, reason = radar_pretool_hook.evaluate_pretool_command(
                    command, cwd="/workspace/demo-app", env={}
                )
                self.assertEqual(decision, "deny")
                self.assertEqual(reason, "raw_anchor_relay_scan")

    def test_handle_payload_fail_open_and_fallback_formats(self) -> None:
        fail_open_inputs = [
            b"",
            b"{invalid json",
            b"[]",
            b'"string"',
            b"\xff\xfe",
            b" " * (radar_pretool_hook.MAX_STDIN_BYTES + 1),
            json.dumps(
                {
                    "toolCall": {
                        "name": "read_file",
                        "args": {"Path": "/home/dev/.gemini/antigravity/brain/*/transcript.jsonl"},
                    }
                }
            ).encode("utf-8"),
        ]
        for raw in fail_open_inputs:
            with self.subTest(raw_len=len(raw)):
                self.assertEqual(
                    radar_pretool_hook.handle_payload(raw, env={}),
                    {"decision": "allow"},
                )

        # 驗證 tool_name/tool_input fallback 格式亦能正確攔截並附帶替代指令與逃生門
        fallback_payload = json.dumps(
            {
                "tool_name": "run_command",
                "tool_input": {
                    "command": "find /home/dev/.gemini/antigravity/brain -name transcript.jsonl"
                },
                "cwd": "/workspace/demo-app",
            }
        ).encode("utf-8")
        result = radar_pretool_hook.handle_payload(fallback_payload, env={})
        self.assertEqual(result["decision"], "deny")
        self.assertIn("resume_paused.py --scan", result["reason"])
        self.assertIn("AGY_ALLOW_RAW_TRANSCRIPT_SCAN=1", result["reason"])

    def test_subprocess_cli_end_to_end(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k != "AGY_ALLOW_RAW_TRANSCRIPT_SCAN"
        }
        allow_payload = json.dumps(
            {
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}},
                "cwd": "/workspace/demo-app",
            }
        )
        deny_payload = json.dumps(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": "ls /home/dev/.gemini/antigravity/brain/*/transcript.jsonl"
                    },
                },
                "cwd": "/workspace/demo-app",
            }
        )

        proc_allow = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT)],
            input=allow_payload,
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=5,
        )
        self.assertEqual(proc_allow.returncode, 0)
        self.assertEqual(json.loads(proc_allow.stdout), {"decision": "allow"})

        proc_deny = subprocess.run(
            [sys.executable, str(HOOK_SCRIPT)],
            input=deny_payload,
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=5,
        )
        self.assertEqual(proc_deny.returncode, 0)
        deny_json = json.loads(proc_deny.stdout)
        self.assertEqual(deny_json["decision"], "deny")
        self.assertIn("resume_paused.py --scan", deny_json["reason"])

    def test_hooks_json_and_install_contract(self) -> None:
        hooks_data = json.loads((ROOT / "hooks.json").read_text(encoding="utf-8"))
        plugin_hooks = hooks_data["agy-session-radar"]
        self.assertIn("Stop", plugin_hooks)
        self.assertIn("SessionStart", plugin_hooks)
        pretool = plugin_hooks["PreToolUse"]
        self.assertEqual(len(pretool), 1)
        self.assertEqual(pretool[0]["matcher"], "run_command")
        self.assertEqual(
            pretool[0]["hooks"][0]["command"],
            "python3 ./scripts/radar_pretool_hook.py",
        )
        install_sh = (SCRIPTS_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertIn("radar_*.py", install_sh)
        self.assertIn('chmod +x "$DEST/scripts/"*.py', install_sh)


if __name__ == "__main__":
    unittest.main()
