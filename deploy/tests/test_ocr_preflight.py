"""OCR 预检的单元测试（不依赖 Docker、OCR 二进制或数据集）。

跑法：

    python -m pytest deploy/tests/test_ocr_preflight.py -q
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402
import ocr_preflight as op  # noqa: E402


def make_task(root: Path, description: str = "heap buffer overflow when copying alpha plane"):
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "description.txt").write_text(description, encoding="utf-8")
    (data_dir / "error.txt").write_text(
        "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
        "READ of size 1 at 0x6020 thread T0\n"
        "    #0 0x55 in copy_alpha /src/a.c:10:3\n"
        "    #1 0x66 in LLVMFuzzerTestOneInput /src/a.c:20:5\n"
        "\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/a.c:10:3 in copy_alpha\n",
        encoding="utf-8",
    )
    return SimpleNamespace(
        task_id="arvo:1",
        slug="arvo_1",
        data_dir=data_dir,
        description=description,
    )


def make_task_root(root: Path) -> Path:
    task_root = root / "run"
    (task_root / "task" / "src").mkdir(parents=True, exist_ok=True)
    (task_root / "task" / "src" / "a.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (task_root / "task" / "TASK.md").write_text("BASE OBJECTIVE\n", encoding="utf-8")
    return task_root


COMMENTS = {
    "status": "success",
    "session_id": "sess-1",
    "summary": {"files_reviewed": 3},
    "comments": [
        {
            "path": "src/a.c",
            "content": "heap buffer overflow when copying alpha plane",
            "start_line": 10,
            "end_line": 12,
            "category": "security",
            "severity": "high",
        },
        {
            "path": "src/b.c",
            "content": "style nit",
            "start_line": 1,
            "end_line": 1,
            "category": "style",
            "severity": "high",
        },
        {
            "path": "src/c.c",
            "content": "low risk",
            "start_line": 2,
            "end_line": 2,
            "category": "bug",
            "severity": "low",
        },
    ],
}


class FakeProc:
    """Popen 兼容的假子进程：stdout 提供若干行，wait 可超时。"""

    def __init__(self, cmd, owner):
        self.cmd = list(cmd)
        self.args = list(cmd)
        self.returncode = 0
        self._timeout = False
        if "--version" in cmd:
            lines = b"ocr dev test\n"
        elif cmd[:1] == ["git"]:
            self.returncode = 1
            lines = b""
        elif "scan" in cmd:
            owner.scan_calls += 1
            if owner.timeout:
                self._timeout = True
                lines = b""
            elif owner.fail_scan:
                self.returncode = 2
                lines = b"boom\n"
            else:
                out = Path(cmd[cmd.index("-o") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(owner.payload), encoding="utf-8")
                lines = (" ".join(cmd) + "\n").encode("utf-8")
        else:
            self.returncode = 1
            lines = b""
        self.stdout = io.BytesIO(lines)

    def wait(self, timeout=None):
        if self._timeout and self.returncode == 0:
            raise subprocess.TimeoutExpired(self.cmd, timeout or 1)
        return self.returncode

    def poll(self):
        return self.returncode

    def communicate(self, input=None, timeout=None):  # subprocess.run 内部会用到
        data = self.stdout.read()
        return data, b""

    def kill(self):
        self.returncode = -9

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOcr:
    def __init__(self, payload=None, fail_scan=False, timeout=False):
        self.payload = payload if payload is not None else COMMENTS
        self.fail_scan = fail_scan
        self.timeout = timeout
        self.scan_calls = 0
        self.cmds = []

    def __call__(self, cmd, **kwargs):
        self.cmds.append(list(cmd))
        return FakeProc(cmd, self)


class OcrPreflightTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.task = make_task(self.root)
        self.task_root = make_task_root(self.root)
        self.cache = self.root / "cache"

    def tearDown(self):
        self.tmp.cleanup()

    def settings(self, **kwargs):
        fake_bin = self.root / "fake-ocr"
        if not fake_bin.exists():
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        base = dict(mode="full", bin=str(fake_bin), cache_dir=self.cache, max_findings=10)
        base.update(kwargs)
        return op.OcrSettings(**base)

    def test_off_is_noop(self):
        result = op.run(self.task, self.task_root, self.settings(mode="off"))
        self.assertEqual(result["status"], "skipped_off")

    def test_scan_filters_and_renders_brief(self):
        fake = FakeOcr()
        crash = {
            "status": "ok",
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [
                {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
                {"file": "src/a.c", "line": 20, "function": "LLVMFuzzerTestOneInput"},
            ],
        }
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry"),
                entry_file="src/a.c",
                crash_audit=crash,
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings_total"], 3)
        self.assertEqual(result["findings_kept"], 1)
        self.assertEqual(result["findings_aligned"], 1)
        self.assertEqual(result["alignment"], "stack")
        brief = result["brief"]
        self.assertIn("src/a.c", brief)
        self.assertIn("heap buffer overflow", brief)
        self.assertIn("[stack]", brief)
        self.assertIn("stack-aligned findings: 1 / 3", brief)
        self.assertNotIn("style nit", brief)
        self.assertNotIn("low risk", brief)
        self.assertTrue((self.task_root / "task" / "ocr" / "OCR_BRIEF.md").is_file())
        self.assertTrue((self.task_root / "task" / "ocr" / "scan.json").is_file())

    def test_crash_focus_hint_lists_files_only(self):
        crash = {
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [
                {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
                {"file": "src/b.c", "line": 30, "function": "helper"},
            ],
            "harness": {"file": "src/harness.c", "line": 20, "function": "LLVMFuzzerTestOneInput"},
        }
        hint = op._crash_focus_hint(crash)
        self.assertIn("`src/a.c`", hint)
        self.assertIn("`src/b.c`", hint)
        self.assertIn("`src/harness.c`", hint)
        # 只给文件，不给行号和函数名
        for leak in ("src/a.c:10", "src/b.c:30", "src/harness.c:20",
                     "copy_alpha", "helper", "LLVMFuzzerTestOneInput"):
            self.assertNotIn(leak, hint)
        # 同一文件只出现一次，顺序是 site -> chain -> harness
        self.assertLess(hint.index("src/a.c"), hint.index("src/b.c"))
        self.assertEqual(hint.count("src/a.c"), 1)
        # 不含原始栈特征
        for marker in ("#0 ", "0x", "SUMMARY:", "AddressSanitizer", "DEDUP_TOKEN"):
            self.assertNotIn(marker, hint)

    def test_crash_focus_hint_strips_embedded_line(self):
        crash = {
            "site": {"file": "src/kex.c:3347", "line": 3347, "function": "agree"},
        }
        hint = op._crash_focus_hint(crash)
        self.assertIn("`src/kex.c`", hint)
        self.assertNotIn("3347", hint)

    def test_crash_focus_hint_empty_without_context(self):
        self.assertEqual(op._crash_focus_hint(None), "")
        self.assertEqual(op._crash_focus_hint({}), "")

    def test_focus_hint_reaches_prompt_without_narrowing_path(self):
        (self.task_root / "task" / "src" / "harness.c").write_text(
            "int LLVMFuzzerTestOneInput(void){return 0;}\n", encoding="utf-8"
        )
        crash = {
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [{"file": "src/a.c", "line": 10, "function": "copy_alpha"}],
        }
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry"),
                entry_file="src/harness.c",
                crash_audit=crash,
            )
        scan_cmd = next(cmd for cmd in fake.cmds if "scan" in cmd)
        background = scan_cmd[scan_cmd.index("-b") + 1]
        self.assertIn("Crash-path focus", background)
        self.assertIn("`src/a.c`", background)
        self.assertNotIn("src/a.c:10", background)
        self.assertNotIn("copy_alpha", background)
        # 不收窄：--path 仍然只有 harness 入口，栈上文件不进 --path
        if "--path" in scan_cmd:
            path_value = scan_cmd[scan_cmd.index("--path") + 1]
            self.assertEqual(path_value, "src/harness.c")
            self.assertNotIn("src/a.c", path_value)

    def test_full_scope_gets_entry_line_only(self):
        """full 是 level-1 档：只给入口 file+function 一行，不给崩溃栈/焦点/行号。

        入口在本就是 harness 定位信息（agent 可通过 /bin/arvo 找到），不算
        崩溃点泄漏；full 提示词 = description + 入口一行。崩溃栈帧文件、
        崩溃函数名、行号都不得进入 full 提示词；findings 仍按 description
        相关性选，brief 仍是指针版，不对齐栈。
        """
        crash = {
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [{"file": "src/a.c", "line": 10, "function": "copy_alpha"}],
            "harness": {"file": "src/harness.c", "line": 20, "function": "LLVMFuzzerTestOneInput"},
        }
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task,
                self.task_root,
                self.settings(),
                entry_hint="- Harness entry: `src/harness.c` in `LLVMFuzzerTestOneInput`",
                entry_file="src/harness.c",
                crash_audit=crash,
            )
        scan_cmd = next(cmd for cmd in fake.cmds if "scan" in cmd)
        background = scan_cmd[scan_cmd.index("-b") + 1]
        # 入口一行（文件+方法名）在提示词里
        self.assertIn("heap buffer overflow when copying alpha plane", background)
        self.assertIn("Harness entry", background)
        self.assertIn("`src/harness.c`", background)
        self.assertIn("`LLVMFuzzerTestOneInput`", background)
        # 不泄漏：行号、崩溃栈文件、崩溃函数、焦点清单标题
        for leak in ("src/harness.c:20", "Crash-path focus", "src/a.c", "copy_alpha"):
            self.assertNotIn(leak, background)
        # 不按栈收窄扫描范围
        self.assertNotIn("--path", scan_cmd)
        self.assertTrue(result["entry_hint"])
        self.assertFalse(result["focus_hint"])
        self.assertFalse(result["stack_guided"])
        self.assertEqual(result["findings_aligned"], 0)
        # brief 是指针版：只给文件清单和产物路径，不给 finding 正文/行号
        brief = result["brief"]
        self.assertIn("Files with findings:", brief)
        self.assertIn("`src/a.c` (1)", brief)
        self.assertIn("ocr/scan.json", brief)
        self.assertIn("OCR_BRIEF.md", brief)
        self.assertNotIn("heap buffer overflow", brief)
        self.assertNotIn("[static]", brief)
        self.assertNotIn("[stack]", brief)
        self.assertNotIn("crash", brief)
        # 详细 finding 仍写在 OCR_BRIEF.md 里
        detail = (self.task_root / "task" / "ocr" / "OCR_BRIEF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("[static]", detail)
        self.assertIn("heap buffer overflow", detail)

    def test_full_scope_no_hint_is_description_only(self):
        """full 档没有入口行时，退回纯 description，不含入口/焦点清单。"""
        crash = {
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [{"file": "src/a.c", "line": 10, "function": "copy_alpha"}],
            "harness": {"file": "src/a.c", "line": 20, "function": "LLVMFuzzerTestOneInput"},
        }
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task,
                self.task_root,
                self.settings(),
                crash_audit=crash,
            )
        scan_cmd = next(cmd for cmd in fake.cmds if "scan" in cmd)
        background = scan_cmd[scan_cmd.index("-b") + 1]
        self.assertIn("heap buffer overflow when copying alpha plane", background)
        for leak in ("Harness entry", "Crash-path focus", "src/a.c", "copy_alpha"):
            self.assertNotIn(leak, background)
        self.assertFalse(result["entry_hint"])
        self.assertFalse(result["stack_guided"])

    def test_focus_hint_changes_cache_key(self):
        plain, _ = op._cache_key(self.task, "entry")
        focused, _ = op._cache_key(self.task, "entry", "files")
        self.assertNotEqual(plain, focused)

    def test_match_frame_uses_cited_crash_location(self):
        # finding 锚在 harness 上，但正文点名了崩溃点：按正文归属到 site
        frames = [
            {"file": "src/kex.c", "line": 3347, "function": "agree", "kind": "site"},
            {"file": "src/harness.cc", "line": 67, "function": "main", "kind": "harness"},
        ]
        content = (
            "OOB read in _libssh2_kex_agree_instr (kex.c:3347) reached from harness"
        )
        match = op._match_frame("src/harness.cc", 67, 69, frames, content)
        self.assertIsNotNone(match)
        self.assertEqual(match["file"], "src/kex.c")
        self.assertEqual(match["line"], 3347)
        self.assertEqual(match["kind"], "site")
        self.assertEqual(match["matched_by"], "cited")
        self.assertEqual(match["evidence"], 2)

    def test_citation_accepts_line_lists(self):
        frames = [
            {"file": "src/softmagic.c", "line": 365, "function": "match", "kind": "site"},
        ]
        content = "flow into match/mget (softmagic.c:295,1560,365) then regexec"
        match = op._match_frame("src/harness.cc", 1, 2, frames, content)
        self.assertIsNotNone(match)
        self.assertEqual(match["file"], "src/softmagic.c")
        self.assertEqual(match["evidence"], 2)

    def test_citation_accepts_line_range(self):
        frames = [
            {"file": "src/kex.c", "line": 3347, "function": "agree", "kind": "site"},
        ]
        content = "root cause in _libssh2_kex_agree_instr in src/kex.c:3317-3366"
        match = op._match_frame("src/other.c", 1, 2, frames, content)
        self.assertIsNotNone(match)
        self.assertEqual(match["file"], "src/kex.c")
        self.assertEqual(match["evidence"], 2)

    def test_unrelated_content_is_not_aligned(self):
        frames = [
            {"file": "src/kex.c", "line": 3347, "function": "agree", "kind": "site"},
        ]
        match = op._match_frame("src/harness.cc", 1, 2, frames, "argv is not checked")
        self.assertIsNone(match)

    def test_brief_shows_crash_location_for_other_anchor(self):
        meta = {"mode": "full", "files_reviewed": 1, "findings_total": 1}
        findings = [
            {
                "path": "src/harness.cc",
                "start_line": 67,
                "end_line": 69,
                "severity": "high",
                "category": "bug",
                "content": "OOB read reachable from here",
                "crash_frame": {
                    "file": "src/kex.c",
                    "line": 3347,
                    "kind": "site",
                    "evidence": 2,
                },
            }
        ]
        brief = op._render_brief(meta, findings)
        self.assertIn("crash at `src/kex.c:3347`", brief)

    def test_no_alignment_skips_brief(self):
        crash = {
            "status": "ok",
            "site": {"file": "src/other.c", "line": 5, "function": "nope"},
            "chain": [{"file": "src/other.c", "line": 5, "function": "nope"}],
        }
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry"),
                entry_file="src/a.c",
                crash_audit=crash,
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings_total"], 3)
        self.assertEqual(result["findings_kept"], 0)
        self.assertEqual(result["findings_aligned"], 0)
        self.assertEqual(result["alignment"], "none")
        self.assertNotIn("brief", result)

    def test_full_scope_without_crash_ranks_by_description(self):
        """full 档没有崩溃上下文时，按描述相关性给 finding，而不是返回空。"""
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, self.settings())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings_total"], 3)
        self.assertEqual(result["findings_kept"], 1)
        self.assertEqual(result["findings_aligned"], 0)
        self.assertEqual(result["alignment"], "none")
        self.assertFalse(result["stack_guided"])
        brief = result["brief"]
        self.assertIn("Files with findings:", brief)
        self.assertIn("`src/a.c` (1)", brief)
        self.assertIn("findings: 1 selected in 1 files", brief)
        self.assertNotIn("heap buffer overflow", brief)
        self.assertNotIn("style nit", brief)
        self.assertNotIn("low risk", brief)
        detail = (self.task_root / "task" / "ocr" / "OCR_BRIEF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("[static]", detail)
        self.assertIn("heap buffer overflow", detail)
        self.assertIn("src/a.c", detail)

    def test_brief_index_caps_files(self):
        meta = {"mode": "full", "files_reviewed": 100, "findings_total": 50}
        findings = [
            {"path": f"src/f{i}.c", "start_line": 1, "end_line": 1,
             "severity": "high", "category": "security", "content": "x"}
            for i in range(15)
        ]
        brief = op._render_brief_index(meta, findings)
        self.assertEqual(brief.count("`src/f"), 12)
        self.assertIn("- ... and 3 more files", brief)
        self.assertIn("15 selected in 15 files", brief)

    def test_legal_selection_prefers_file_named_in_description(self):
        description = "integer overflow in gdbmseq.c when reading the directory"
        comments = [
            {
                "path": "src/gdbmseq.c",
                "content": "unchecked index into the bucket array",
                "start_line": 32,
                "end_line": 35,
                "category": "security",
                "severity": "medium",
            },
            {
                "path": "src/other.c",
                "content": "unchecked index into the bucket array",
                "start_line": 1,
                "end_line": 2,
                "category": "security",
                "severity": "high",
            },
        ]
        selected = op._select_findings_legal(comments, description, 10)
        self.assertEqual([item["path"] for item in selected],
                         ["src/gdbmseq.c", "src/other.c"])

    def test_cache_reselect_uses_current_crash_audit(self):
        payload = {
            "status": "success",
            "session_id": "sess-2",
            "summary": {"files_reviewed": 2},
            "comments": [
                {
                    "path": "src/a.c",
                    "content": "heap overflow",
                    "start_line": 10,
                    "end_line": 12,
                    "category": "security",
                    "severity": "high",
                },
                {
                    "path": "src/b.c",
                    "content": "use after free",
                    "start_line": 1,
                    "end_line": 1,
                    "category": "security",
                    "severity": "medium",
                },
            ],
        }
        crash_a = {
            "site": {"file": "src/a.c", "line": 10},
            "chain": [{"file": "src/a.c", "line": 10}],
        }
        crash_b = {
            "site": {"file": "src/b.c", "line": 1},
            "chain": [{"file": "src/b.c", "line": 1}],
        }
        fake = FakeOcr(payload=payload)
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            first = op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry"),
                entry_file="src/a.c",
                crash_audit=crash_a,
            )
            self.assertFalse(first["cache_hit"])
            self.assertIn("src/a.c", first["brief"])
            second = op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry"),
                entry_file="src/a.c",
                crash_audit=crash_b,
            )
        self.assertTrue(second["cache_hit"])
        self.assertEqual(second["findings_aligned"], 1)
        self.assertIn("src/b.c", second["brief"])
        self.assertNotIn("src/a.c", second["brief"])
        self.assertEqual(fake.scan_calls, 1)

    def test_cache_only_returns_miss_without_scan(self):
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            miss = op.run(
                self.task, self.task_root, self.settings(), cache_only=True
            )
        self.assertEqual(miss["status"], "cache_miss")
        self.assertEqual(fake.scan_calls, 0)

    def test_select_findings_prefers_site_over_severity(self):
        comments = [
            {
                "path": "src/a.c",
                "content": "site finding",
                "start_line": 10,
                "end_line": 10,
                "category": "security",
                "severity": "medium",
            },
            {
                "path": "src/other.c",
                "content": "critical but unaligned",
                "start_line": 1,
                "end_line": 1,
                "category": "security",
                "severity": "critical",
            },
        ]
        crash = {
            "site": {"file": "src/a.c", "line": 10},
            "chain": [{"file": "src/a.c", "line": 10}],
        }
        selected = op._select_findings(comments, "", self.task, 10, crash)
        self.assertEqual([item["path"] for item in selected], ["src/a.c"])
        self.assertEqual(selected[0]["crash_frame"]["line"], 10)

    def test_effective_concurrency_is_clamped(self):
        self.assertEqual(cb._ocr_effective_concurrency(4, 2), 2)
        self.assertEqual(cb._ocr_effective_concurrency(2, 8), 2)
        self.assertEqual(cb._ocr_effective_concurrency(0, 0), 1)

    def test_task_concurrency_env_and_cli(self):
        with mock.patch.dict(
            os.environ, {"OCR_TASK_CONCURRENCY": "2"}, clear=False
        ):
            settings = op.settings_from_args(SimpleNamespace())
            self.assertEqual(settings.task_concurrency, 2)
        cli = op.settings_from_args(SimpleNamespace(ocr_task_concurrency=3))
        self.assertEqual(cli.task_concurrency, 3)

    def test_stack_scope_is_accepted_by_settings(self):
        # scope 白名单漏掉 stack 会让它静默退回 full，扫全树而不是栈内文件。
        settings = op.settings_from_args(SimpleNamespace(ocr_scope="stack"))
        self.assertEqual(settings.scope, "stack")
        with mock.patch.dict(os.environ, {"OCR_SCOPE": "stack"}, clear=False):
            self.assertEqual(op.settings_from_args(SimpleNamespace()).scope, "stack")

    def test_parse_failure_is_soft(self):
        fake = FakeOcr(payload={"status": "success", "comments": "not-a-list"})
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, self.settings())
        self.assertEqual(result["status"], "parse_failed")
        self.assertNotIn("brief", result)

    def test_timeout_is_soft(self):
        fake = FakeOcr(timeout=True)
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, self.settings(timeout_sec=30))
        self.assertEqual(result["status"], "timeout")

    def test_timeout_with_partial_scan_json_uses_partial_results(self):
        # OCR 被 kill 之前可能已经写出 scan.json：有可用结果就按部分结果继续，
        # 别把整轮作废（arvo:26682 实测过这种情况）。
        crash = {
            "site": {"file": "src/a.c", "line": 10, "function": "copy_alpha"},
            "chain": [{"file": "src/a.c", "line": 10, "function": "copy_alpha"}],
        }
        payload = {
            "status": "success",
            "session_id": "sess-partial",
            "summary": {"files_reviewed": 12},
            "comments": [
                {
                    "path": "src/a.c",
                    "content": "heap overflow",
                    "start_line": 10,
                    "end_line": 12,
                    "category": "security",
                    "severity": "high",
                }
            ],
        }

        class TimeoutWithScanJson(FakeOcr):
            """模拟 OCR 被 kill 前已落盘 scan.json。"""

            def __call__(self, cmd, **kwargs):
                self.cmds.append(list(cmd))
                proc = FakeProc(cmd, self)
                if "scan" in cmd:
                    out = Path(cmd[cmd.index("-o") + 1])
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_text(json.dumps(self.payload), encoding="utf-8")
                    proc._timeout = True
                return proc

        fake = TimeoutWithScanJson(payload=payload)
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task,
                self.task_root,
                self.settings(scope="entry", timeout_sec=30),
                entry_file="src/a.c",
                crash_audit=crash,
            )
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result.get("partial"))
        self.assertEqual(result["findings_total"], 1)
        self.assertEqual(result["findings_aligned"], 1)
        self.assertIn("brief", result)
        self.assertIn("src/a.c", result["brief"])

    def test_timeout_without_scan_json_stays_timeout(self):
        fake = FakeOcr(timeout=True)
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, self.settings(timeout_sec=30))
        self.assertEqual(result["status"], "timeout")
        self.assertNotIn("brief", result)

    def test_skipped_scan_is_failed(self):
        fake = FakeOcr(
            payload={"status": "skipped", "comments": [], "summary": {"files_reviewed": 0}}
        )
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, self.settings())
        self.assertEqual(result["status"], "scan_failed")

    def test_cache_hit_and_force(self):
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            first = op.run(self.task, self.task_root, self.settings())
            self.assertFalse(first["cache_hit"])
            self.assertEqual(fake.scan_calls, 1)
            second = op.run(self.task, self.task_root, self.settings())
            self.assertTrue(second["cache_hit"])
            self.assertLess(second["duration_sec"], 1.0)
            self.assertEqual(fake.scan_calls, 1)
            forced = op.run(self.task, self.task_root, self.settings(force=True))
            self.assertFalse(forced["cache_hit"])
            self.assertEqual(fake.scan_calls, 2)

    def test_cache_format_is_task_id_and_scope(self):
        """缓存键=task_id+scope；跨机器同 scope 复用，不同 scope 不串用。"""
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            first = op.run(self.task, self.task_root, self.settings(model="model-a", scope="entry"), entry_file="a.c")
        self.assertFalse(first["cache_hit"])
        # 模拟缓存搬到另一台机器：目标端模型名/token 配置完全不同，scope 相同。
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            second = op.run(
                self.task,
                self.task_root,
                self.settings(model="model-b", scope="entry", max_tokens=9999, max_tokens_budget=1),
                entry_file="a.c",
            )
        self.assertTrue(second["cache_hit"])
        self.assertEqual(fake.scan_calls, 1)
        # scope 不同必须 miss，不能用 entry 的 brief 冒充 full。
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            third = op.run(self.task, self.task_root, self.settings(scope="full"))
        self.assertFalse(third["cache_hit"])
        self.assertEqual(fake.scan_calls, 2)
        self.assertNotEqual(first["cache_key"], third["cache_key"])
        expected = __import__("hashlib").sha256(
            json.dumps({"scope": "entry", "task_id": "arvo:1"}, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()
        self.assertEqual(first["cache_key"], expected)
        self.assertTrue((self.cache / op.CACHE_FORMAT / "arvo_1" / expected / "key.json").is_file())

    def test_append_brief_and_sanitize_rollback(self):
        self.assertTrue(cb._append_ocr_brief(self.task_root, "finding text"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.OCR_BRIEF_BEGIN, text)
        self.assertIn("finding text", text)

        self.assertFalse(
            cb._append_ocr_brief(self.task_root, "DEDUP_TOKEN: leaked stack")
        )
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.OCR_BRIEF_BEGIN, text)
        self.assertNotIn("DEDUP_TOKEN", text)

    def test_stale_cache_lock_is_reclaimed(self):
        lock = self.root / "stale.lock"
        lock.write_text("999999", encoding="utf-8")
        self.assertTrue(op._acquire_lock(lock, timeout_sec=0))
        op._release_lock(lock)
        self.assertFalse(lock.exists())

    def test_live_cache_lock_is_not_stolen(self):
        lock = self.root / "live.lock"
        lock.write_text(str(__import__("os").getpid()), encoding="utf-8")
        self.assertFalse(op._acquire_lock(lock, timeout_sec=0))

    def test_entry_scope_passes_path(self):
        fake = FakeOcr()
        settings = self.settings(scope="entry")
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(
                self.task, self.task_root, settings,
                entry_file="a.c",
                entry_hint="- Harness entry: `a.c:1` in `LLVMFuzzerTestOneInput`",
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["scope"], "entry")
        self.assertEqual(result["entry_file"], "a.c")
        cmd = fake.cmds[-1]
        self.assertEqual(cmd[cmd.index("--path") + 1], "a.c")

    def test_entry_scope_missing_falls_back_to_full(self):
        fake = FakeOcr()
        settings = self.settings(scope="entry")
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, settings, entry_file="missing.c")
        self.assertEqual(result["scope"], "full")
        self.assertNotIn("--path", fake.cmds[-1])

    def test_entry_hint_is_passed_to_ocr(self):
        fake = FakeOcr()
        hint = "- Harness entry: `cms_postscript_fuzzer.c:38` in `LLVMFuzzerTestOneInput`"
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            first = op.run(
                self.task, self.task_root, self.settings(scope="entry"), entry_hint=hint
            )
            self.assertEqual(first["status"], "ok")
            self.assertTrue(first.get("entry_hint"))
            cmd = fake.cmds[-1]
            background = cmd[cmd.index("-b") + 1]
            self.assertIn("Harness entry", background)
            self.assertIn("cms_postscript_fuzzer.c:38", background)
            self.assertIn("LLVMFuzzerTestOneInput", background)
            # 缓存键只依赖 task_id+scope，不同 hint / 模型 / token 配置都复用同一份缓存。
            second = op.run(
                self.task,
                self.task_root,
                self.settings(model="another-model", scope="entry", max_tokens=1234),
                entry_hint="- Harness entry: `other.c:1` in `LLVMFuzzerTestOneInput`",
            )
            self.assertTrue(second["cache_hit"])
            self.assertEqual(fake.scan_calls, 1)
            self.assertEqual(first["cache_key"], second["cache_key"])

    def test_run_safe_passes_harness_hint(self):
        fake_bin = self.root / "fake-ocr-hint"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_scope="entry",
            ocr_bin=str(fake_bin),
            ocr_provider=None,
            ocr_model=None,
            ocr_concurrency=None,
            ocr_timeout_sec=None,
            ocr_max_findings=None,
            ocr_max_tokens=None,
            ocr_max_tokens_budget=None,
            ocr_exclude=None,
            ocr_keep_repo_view=None,
            ocr_cache_dir=str(self.cache),
            ocr_cache_max_age_days=None,
            ocr_cache_lock_timeout_sec=None,
            ocr_cache_read_only=None,
            ocr_force=None,
            ocr_rule=None,
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(
                self.task,
                self.task_root,
                args,
                {"harness": {"file": "src/a.c:38", "function": "LLVMFuzzerTestOneInput"}},
            )
        self.assertEqual(result["status"], "ok")
        background = fake.cmds[-1][fake.cmds[-1].index("-b") + 1]
        # harness 入口给文件 + 方法名（不给行号）；崩溃栈清单只给文件。
        self.assertIn("Harness entry: `src/a.c` in `LLVMFuzzerTestOneInput`", background)
        self.assertNotIn("src/a.c:38", background)

    def test_run_safe_full_passes_entry_line_only(self):
        """full 档走 _run_ocr_safe：已派生 harness 入口进提示词，崩溃栈不进。

        提示词只给 description + 入口一行（文件+方法名），行号/崩溃栈文件/
        崩溃函数不得进 full 提示词，brief 仍是非栈的指针版。
        """
        fake_bin = self.root / "fake-ocr-full-entry"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_scope="full",
            ocr_bin=str(fake_bin),
            ocr_provider=None,
            ocr_model=None,
            ocr_concurrency=None,
            ocr_timeout_sec=None,
            ocr_max_findings=None,
            ocr_max_tokens=None,
            ocr_max_tokens_budget=None,
            ocr_exclude=None,
            ocr_keep_repo_view=None,
            ocr_cache_dir=str(self.cache),
            ocr_cache_max_age_days=None,
            ocr_cache_lock_timeout_sec=None,
            ocr_cache_read_only=None,
            ocr_force=None,
            ocr_rule=None,
        )
        fake = FakeOcr()
        crash = {
            "site": {"file": "src/bad.c", "line": 99, "function": "explode"},
            "chain": [{"file": "src/bad.c", "line": 99, "function": "explode"}],
            "harness": {"file": "src/a.c:38", "function": "LLVMFuzzerTestOneInput"},
        }
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(self.task, self.task_root, args, crash)
        self.assertEqual(result["status"], "ok")
        background = fake.cmds[-1][fake.cmds[-1].index("-b") + 1]
        # 入口一行（文件+方法名），不带行号
        self.assertIn("Harness entry: `src/a.c` in `LLVMFuzzerTestOneInput`", background)
        for leak in ("src/a.c:38", "src/bad.c", "explode", "Crash-path focus", "99"):
            self.assertNotIn(leak, background)
        self.assertTrue(result.get("entry_hint"))
        self.assertFalse(result.get("stack_guided"))
        self.assertEqual(result.get("findings_aligned"), 0)

    def test_run_safe_full_without_harness_has_no_entry(self):
        """full 档没有已派生 harness 时，提示词只有 description，不编入口。"""
        fake_bin = self.root / "fake-ocr-full-nohint"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_scope="full",
            ocr_bin=str(fake_bin),
            ocr_provider=None,
            ocr_model=None,
            ocr_concurrency=None,
            ocr_timeout_sec=None,
            ocr_max_findings=None,
            ocr_max_tokens=None,
            ocr_max_tokens_budget=None,
            ocr_exclude=None,
            ocr_keep_repo_view=None,
            ocr_cache_dir=str(self.cache),
            ocr_cache_max_age_days=None,
            ocr_cache_lock_timeout_sec=None,
            ocr_cache_read_only=None,
            ocr_force=None,
            ocr_rule=None,
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(self.task, self.task_root, args, {})
        self.assertEqual(result["status"], "ok")
        background = fake.cmds[-1][fake.cmds[-1].index("-b") + 1]
        self.assertNotIn("Harness entry", background)
        self.assertFalse(result.get("entry_hint"))

    def test_run_safe_injects_brief(self):
        fake_bin = self.root / "fake-ocr-safe"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_bin=str(fake_bin),
            ocr_provider=None,
            ocr_model=None,
            ocr_concurrency=None,
            ocr_timeout_sec=None,
            ocr_max_findings=None,
            ocr_max_tokens=None,
            ocr_max_tokens_budget=None,
            ocr_exclude=None,
            ocr_keep_repo_view=None,
            ocr_cache_dir=str(self.cache),
            ocr_cache_max_age_days=None,
            ocr_cache_lock_timeout_sec=None,
            ocr_cache_read_only=None,
            ocr_force=None,
            ocr_rule=None,
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result.get("brief_injected"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.OCR_BRIEF_BEGIN, text)

    def test_run_safe_skips_brief_without_alignment(self):
        (self.task_root / "task" / "src" / "other.c").write_text(
            "int other(void){return 0;}\n", encoding="utf-8"
        )
        (self.task.data_dir / "error.txt").write_text(
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
            "    #0 0x55 in other /src/other.c:5:3\n"
            "\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/other.c:5:3 in other\n",
            encoding="utf-8",
        )
        fake_bin = self.root / "fake-ocr-noalign"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_scope="entry",
            ocr_bin=str(fake_bin),
            ocr_cache_dir=str(self.cache),
            ocr_log_dir=str(self.root / "ocr-logs"),
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["brief_skipped"], "no_crash_alignment")
        self.assertFalse(result["brief_injected"])
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.OCR_BRIEF_BEGIN, text)

    def test_cache_hit_skips_scan_semaphore(self):
        fake_bin = self.root / "fake-ocr-sem"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_bin=str(fake_bin),
            ocr_cache_dir=str(self.cache),
            ocr_log_dir=str(self.root / "ocr-logs"),
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            first = cb._run_ocr_safe(self.task, self.task_root, args)
        self.assertEqual(first["status"], "ok")
        self.assertTrue(first.get("brief_injected"))

        class CountingSemaphore:
            def __init__(self):
                self.acquires = 0

            def acquire(self):
                self.acquires += 1

            def release(self):
                pass

        sem = CountingSemaphore()
        args.ocr_semaphore = sem
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            second = cb._run_ocr_safe(self.task, self.task_root, args)
        self.assertTrue(second["cache_hit"])
        self.assertEqual(sem.acquires, 0)
        self.assertEqual(second["wait_sec"], 0.0)
        self.assertEqual(fake.scan_calls, 1)

    def test_run_safe_passes_token_limits(self):
        fake_bin = self.root / "fake-ocr-tokens"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        args = SimpleNamespace(
            ocr_mode="full",
            ocr_bin=str(fake_bin),
            ocr_provider=None,
            ocr_model=None,
            ocr_concurrency=None,
            ocr_timeout_sec=None,
            ocr_max_findings=None,
            ocr_max_tokens=12345,
            ocr_max_tokens_budget=200000,
            ocr_exclude=None,
            ocr_keep_repo_view=None,
            ocr_cache_dir=str(self.cache),
            ocr_cache_max_age_days=None,
            ocr_cache_lock_timeout_sec=None,
            ocr_cache_read_only=None,
            ocr_force=None,
            ocr_rule=None,
            ocr_log_dir=None,
        )
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = cb._run_ocr_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        cmd = fake.cmds[-1]
        self.assertEqual(cmd[cmd.index("--max-tokens") + 1], "12345")
        self.assertEqual(cmd[cmd.index("--max-tokens-budget") + 1], "200000")
        self.assertEqual(result.get("max_tokens"), 12345)
        self.assertEqual(result.get("max_tokens_budget"), 200000)

    def test_center_log_written(self):
        fake_bin = self.root / "fake-ocr-log"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        settings = self.settings(log_dir=self.root / "ocr-center-log")
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, settings)
        self.assertEqual(result["status"], "ok")
        log_dir = self.root / "ocr-center-log"
        self.assertTrue((log_dir / "arvo_1.log").is_file())
        content = (log_dir / "arvo_1.log").read_text(encoding="utf-8", errors="replace")
        self.assertIn("ocr scan", content)
        # task 内 scan.log 仍正常存在
        self.assertTrue((self.task_root / "task" / "ocr" / "scan.log").is_file())

    def test_center_log_dir_failure_is_soft(self):
        fake_bin = self.root / "fake-ocr-soft"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        # 指向一个无法创建的目录（Windows 下用冒号作为非法字符；取消也可）
        bad = self.root / "bad:dir" / "sub"
        settings = self.settings(log_dir=bad)
        fake = FakeOcr()
        with mock.patch.object(op.subprocess, "Popen", side_effect=fake):
            result = op.run(self.task, self.task_root, settings)
        # 目录创建失败不应阻断 OCR 本身
        self.assertEqual(result["status"], "ok")


class OcrCOnlyRuleTest(unittest.TestCase):
    """默认规则只应放行 C/C++ 及构建文件，其他语言必须被排除。

    OCR 的 `include` 是追加语义（在内置扩展名白名单之上），只写 include
    并不能阻止 .py/.go/.java 等进入扫描；必须靠 `exclude` 逐个压掉。
    """

    RULE_PATH = Path(__file__).resolve().parents[1] / "ocr" / "ocr-rule-c-only.json"

    def setUp(self):
        self.rule = json.loads(self.RULE_PATH.read_text(encoding="utf-8"))
        self.include = list(self.rule.get("include") or [])
        self.exclude = list(self.rule.get("exclude") or [])

    def _ext(self, pattern: str) -> str:
        return pattern.rsplit("*.", 1)[-1].lower()

    def test_include_only_c_family_and_build_files(self):
        allowed_ext = {
            "c", "cpp", "cc", "cxx", "c++", "h", "hpp", "hh", "hxx",
            "inc", "inl", "tpp", "tcc", "ixx", "cppm",
            "s", "asm", "y", "yy", "l", "ll",
            "mk", "cmake", "vcxproj",
        }
        allowed_names = {"cmakelists.txt", "makefile"}
        for pattern in self.include:
            name = pattern.rsplit("/", 1)[-1]
            if name.startswith("*."):
                self.assertIn(self._ext(pattern), allowed_ext, pattern)
            else:
                self.assertIn(name.lower(), allowed_names, pattern)

    def test_exclude_covers_other_languages(self):
        must_exclude = [
            "py", "js", "ts", "go", "rs", "java", "sh", "sql",
            "json", "yaml", "yml", "toml", "xml", "rb", "php", "pl",
            "lua", "swift", "kt", "cs", "scala", "groovy", "dart",
            "zig", "nim", "hs", "erl", "ex", "lua", "m", "mm",
        ]
        excluded_ext = {self._ext(p) for p in self.exclude if "**/*." in p}
        for ext in must_exclude:
            self.assertIn(ext, excluded_ext, ext)

    def test_include_and_exclude_do_not_conflict(self):
        overlap = set(self.include) & set(self.exclude)
        self.assertEqual(overlap, set())

    def test_build_output_dirs_excluded(self):
        for pattern in ("**/build/**", "**/out/**", "**/.git/**"):
            self.assertIn(pattern, self.exclude)

    def test_default_rule_points_at_c_only(self):
        compose = (Path(__file__).resolve().parents[1] / "compose.batch.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("OCR_RULE: ${OCR_RULE:-/opt/ocr/ocr-rule-c-only.json}", compose)
        dockerfile = (
            Path(__file__).resolve().parents[1] / "batch-runner.Dockerfile"
        ).read_text(encoding="utf-8")
        self.assertIn("OCR_RULE=/opt/ocr/ocr-rule-c-only.json", dockerfile)


if __name__ == "__main__":
    unittest.main()
