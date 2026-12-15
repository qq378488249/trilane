"""CodeQL 预检的单元测试（不依赖 Docker、真实 CodeQL 或数据集）。

跑法：

    python -m pytest deploy/tests/test_codeql_preflight.py -q
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb


def make_task(root: Path, description: str = "heap buffer overflow when copying alpha plane"):
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "description.txt").write_text(description, encoding="utf-8")
    return SimpleNamespace(
        task_id="arvo:1",
        slug="arvo_1",
        data_dir=data_dir,
        description=description,
    )


def make_task_root(root: Path) -> Path:
    task_root = root / "run"
    src = task_root / "task" / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "a.c").write_text(
        "int main(void){return 0;}\n", encoding="utf-8"
    )
    (src / "b.c").write_text(
        "void cpy(char *d, char *s, int n) { }\n", encoding="utf-8"
    )
    (task_root / "task" / "TASK.md").write_text("BASE OBJECTIVE\n", encoding="utf-8")
    return task_root


def sarif_payload() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "cpp/overflow-buffer",
                                "name": "Out-of-bounds write",
                                "properties": {
                                    "security-severity": "8.1",
                                    "precision": "high",
                                    "tags": ["security", "external/cwe/cwe-787"],
                                },
                            },
                            {
                                "id": "cpp/use-after-free",
                                "name": "Use after free",
                                "properties": {
                                    "security-severity": "8.8",
                                    "tags": ["security", "external/cwe/cwe-416"],
                                },
                            },
                            {
                                "id": "cpp/weak-crypto",
                                "name": "Weak crypto",
                                "properties": {
                                    "security-severity": "5.0",
                                    "tags": ["security"],
                                },
                            },
                            {
                                "id": "cpp/unused",
                                "name": "Unused value",
                                "properties": {"security-severity": "0.0", "tags": []},
                            },
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "cpp/overflow-buffer",
                        "message": {"text": "heap buffer overflow while copying alpha plane"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.c"},
                                    "region": {
                                        "startLine": 10,
                                        "snippet": {"text": "memcpy(dst, src, len);"},
                                    },
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "a.c"},
                                                        "region": {"startLine": 5},
                                                    },
                                                    "message": {"text": "len comes from input"},
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "a.c"},
                                                        "region": {"startLine": 10},
                                                    },
                                                    "message": {"text": "memcpy sink"},
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                    {
                        "ruleId": "cpp/use-after-free",
                        "message": {"text": "use after free in close path"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "b.c"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "cpp/weak-crypto",
                        "message": {"text": "weak crypto"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "b.c"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "cpp/unused",
                        "message": {"text": "unused"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "b.c"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }


class FakeProc:
    """Popen 兼容的假子进程。"""

    def __init__(self, cmd, owner):
        self.cmd = list(cmd)
        self.args = list(cmd)
        self.returncode = 0
        self.pid = 424242
        self._timeout_raised = False
        owner.cmds.append(self.cmd)
        lines = ("$ " + " ".join(cmd) + "\n").encode("utf-8")
        if len(cmd) >= 4 and cmd[1] == "database" and cmd[2] == "create":
            db = Path(cmd[3])
            if owner.timeout:
                self._timeout_pending = True
            elif owner.fail_create:
                self.returncode = 2
                lines += b"database creation failed\n"
            else:
                db.mkdir(parents=True, exist_ok=True)
        elif len(cmd) >= 4 and cmd[1] == "database" and cmd[2] == "analyze":
            if owner.fail_analyze:
                self.returncode = 3
                lines += b"query pack missing\n"
            else:
                out = Path(cmd[cmd.index("--output") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                if owner.bad_sarif:
                    out.write_text("{not json", encoding="utf-8")
                else:
                    out.write_text(json.dumps(owner.sarif), encoding="utf-8")
        else:
            self.returncode = 1
        self.stdout = io.BytesIO(lines)
        self._timeout_pending = owner.timeout

    def wait(self, timeout=None):
        if self._timeout_pending and not self._timeout_raised:
            self._timeout_raised = True
            raise subprocess.TimeoutExpired(self.cmd, timeout or 1)
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class FakeCodeQL:
    def __init__(
        self,
        sarif=None,
        fail_create=False,
        fail_analyze=False,
        timeout=False,
        bad_sarif=False,
    ):
        self.sarif = sarif if sarif is not None else sarif_payload()
        self.fail_create = fail_create
        self.fail_analyze = fail_analyze
        self.timeout = timeout
        self.bad_sarif = bad_sarif
        self.cmds: list[list[str]] = []
        self.envs: list[dict] = []

    def popen(self, cmd, **kwargs):
        self.envs.append(dict(kwargs.get("env") or {}))
        return FakeProc(cmd, self)

    def run(self, cmd, **kwargs):
        return SimpleNamespace(
            stdout="CodeQL command-line toolchain release 2.27.6.\n",
            stderr="",
            returncode=0,
        )

    def kinds(self) -> list[str]:
        return [cmd[2] for cmd in self.cmds if len(cmd) >= 3]


class CodeQLPreflightTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.task = make_task(self.root)
        self.task_root = make_task_root(self.root)
        self.cache = self.root / "cache"
        self.fake_bin = self.root / "fake-codeql"
        self.fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def settings(self, **kwargs):
        base = {
            "mode": "full",
            "bin": str(self.fake_bin),
            "cache_dir": self.cache,
            "max_findings": 10,
            "threads": 1,
            "ram_mb": 512,
        }
        base.update(kwargs)
        return cb.CodeQLSettings(**base)

    def run_with(self, fake: FakeCodeQL, settings=None, crash_audit=None):
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            return cb._codeql_run_preflight(
                self.task,
                self.task_root,
                settings or self.settings(),
                log=lambda _msg: None,
                crash_audit=crash_audit,
            )

    def test_off_is_noop(self):
        result = cb._codeql_run_preflight(
            self.task, self.task_root, self.settings(mode="off"), log=lambda _m: None
        )
        self.assertEqual(result["status"], "skipped_off")
        self.assertFalse((self.task_root / "task" / "codeql").exists())

    def test_success_filters_and_renders_brief(self):
        fake = FakeCodeQL()
        result = self.run_with(
            fake,
            settings=self.settings(min_severity="medium"),
            crash_audit={
                "status": "ok",
                "sanitizer": "AddressSanitizer: heap-buffer-overflow",
                "harness": {"file": "a.c:10", "function": "LLVMFuzzerTestOneInput"},
            },
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(fake.kinds(), ["create", "analyze"])
        self.assertEqual(result["findings_total"], 4)
        # low 的 cpp/unused 被过滤；medium 的 weak-crypto 保留。
        self.assertEqual(result["findings_kept"], 3)
        brief = result["brief"]
        self.assertIn("a.c:10", brief)
        self.assertIn("CWE-787", brief)
        self.assertIn("heap buffer overflow", brief)
        self.assertIn("flow:", brief)
        self.assertNotIn("cpp/unused", brief)
        # CWE-787 与 sanitizer 对齐，应该排第一。
        self.assertLess(brief.index("CWE-787"), brief.index("CWE-416"))
        task_codeql = self.task_root / "task" / "codeql"
        self.assertTrue((task_codeql / "CODEQL_BRIEF.md").is_file())
        self.assertTrue((task_codeql / "results" / "scan.sarif").is_file())
        meta = json.loads((task_codeql / "results" / "scan.meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["status"], "ok")
        self.assertEqual(meta["findings_kept"], 3)
        self.assertEqual(meta["codeql_version"], "2.27.6")
        self.assertTrue((task_codeql / "logs" / "codeql.log").is_file())
        # 默认扫描完删除数据库。
        self.assertFalse((task_codeql / "db").exists())

    def test_build_mode_and_limits_in_command(self):
        fake = FakeCodeQL()
        self.run_with(fake, settings=self.settings(threads=3, ram_mb=1024))
        create = fake.cmds[0]
        self.assertEqual(create[create.index("--build-mode") + 1], "none")
        self.assertEqual(create[create.index("--threads") + 1], "3")
        self.assertEqual(create[create.index("--ram") + 1], "1024")
        self.assertIn("--source-root", create)

    def test_threads_zero_is_preserved(self):
        # 0 表示让 CodeQL 按核心数自动选择，不能被夹成 1。
        settings = cb._codeql_settings_from_args(SimpleNamespace(codeql_threads=0))
        self.assertEqual(settings.threads, 0)
        fake = FakeCodeQL()
        self.run_with(fake, settings=self.settings(threads=0))
        create = fake.cmds[0]
        analyze = fake.cmds[1]
        self.assertEqual(create[create.index("--threads") + 1], "0")
        self.assertEqual(analyze[analyze.index("--threads") + 1], "0")

    def test_missing_cli_is_soft(self):
        result = cb._codeql_run_preflight(
            self.task,
            self.task_root,
            self.settings(bin=str(self.root / "no-such-codeql")),
            log=lambda _m: None,
        )
        self.assertEqual(result["status"], "codeql_missing")
        self.assertIsNotNone(result["error"])

    def test_db_failure_is_soft(self):
        result = self.run_with(FakeCodeQL(fail_create=True))
        self.assertEqual(result["status"], "db_failed")
        self.assertIn("database creation failed", result["error"])

    def test_analyze_failure_is_soft(self):
        result = self.run_with(FakeCodeQL(fail_analyze=True))
        self.assertEqual(result["status"], "analyze_failed")
        self.assertIn("query pack missing", result["error"])

    def test_timeout_is_soft(self):
        with mock.patch.object(cb, "_kill_process_tree", return_value=None):
            result = self.run_with(FakeCodeQL(timeout=True), settings=self.settings(timeout_sec=30))
        self.assertEqual(result["status"], "timeout")

    def test_bad_sarif_is_soft(self):
        result = self.run_with(FakeCodeQL(bad_sarif=True))
        self.assertEqual(result["status"], "parse_failed")

    def test_cache_hit_and_force(self):
        fake = FakeCodeQL()
        first = self.run_with(fake)
        self.assertEqual(first["status"], "ok")
        self.assertFalse(first["cache_hit"])
        self.assertEqual(fake.kinds(), ["create", "analyze"])
        second = self.run_with(fake)
        self.assertTrue(second["cache_hit"])
        self.assertEqual(fake.kinds(), ["create", "analyze"])
        forced = self.run_with(fake, settings=self.settings(force=True))
        self.assertFalse(forced["cache_hit"])
        self.assertEqual(fake.kinds(), ["create", "analyze", "create", "analyze"])

    def test_release_lock_respects_ownership(self):
        lock = self.root / "entry.lock"
        lock.write_text("123 other-token 2026-01-01\n", encoding="utf-8")
        cb._codeql_release_lock(lock, "123 my-token 2026-01-01")
        self.assertTrue(lock.exists())
        lock.write_text("123 my-token 2026-01-01\n", encoding="utf-8")
        cb._codeql_release_lock(lock, "123 my-token 2026-01-01")
        self.assertFalse(lock.exists())

    def test_acquire_and_release_lock_token(self):
        lock = self.root / "entry.lock"
        ok, token = cb._codeql_acquire_lock(lock, 5)
        self.assertTrue(ok)
        self.assertTrue(token)
        self.assertEqual(lock.read_text(encoding="utf-8").strip(), token)
        cb._codeql_release_lock(lock, token)
        self.assertFalse(lock.exists())

    def test_stale_lock_reclaimed_only_after_threshold(self):
        lock = self.root / "entry.lock"
        lock.write_text("999 dead-token old\n", encoding="utf-8")
        old = time.time() - 2400
        os.utime(lock, (old, old))
        with mock.patch.object(cb, "_codeql_lock_is_stale", return_value=False):
            ok, token = cb._codeql_acquire_lock(lock, 0, stale_sec=3600)
        self.assertFalse(ok)
        self.assertIsNone(token)
        # 文件年龄超过阈值：回收并拿到新 token。
        ok, token = cb._codeql_acquire_lock(lock, 5, stale_sec=600)
        self.assertTrue(ok)
        self.assertTrue(token)
        self.assertNotIn("dead-token", lock.read_text(encoding="utf-8"))
        cb._codeql_release_lock(lock, token)

    def test_old_pid1_lock_is_stale(self):
        """老格式 pid=1 的锁在容器重启后必须可回收，否则会卡满 stale_sec。"""
        lock = self.root / "entry.lock"
        lock.write_text("1 old-token 2026-01-01\n", encoding="utf-8")
        if os.name != "nt":
            self.assertTrue(cb._codeql_lock_is_stale(lock, stale_sec=999999))
            ok, token = cb._codeql_acquire_lock(lock, 5, stale_sec=999999)
            self.assertTrue(ok)
            cb._codeql_release_lock(lock, token)

    @unittest.skipIf(os.name == "nt", "starttime 是 Linux /proc 字段")
    def test_new_format_lock_pid_reuse_is_stale(self):
        """新格式：pid 存活但 starttime 不同（跨容器）判陈旧。"""
        lock = self.root / "entry.lock"
        current = cb._codeql_process_starttime(os.getpid())
        if not current:
            self.skipTest("/proc starttime 不可用")
        lock.write_text(f"{os.getpid()} 1 other-epoch 2026-01-01\n", encoding="utf-8")
        self.assertTrue(cb._codeql_lock_is_stale(lock, stale_sec=999999))
        lock.write_text(f"{os.getpid()} {current} my-token 2026-01-01\n", encoding="utf-8")
        self.assertFalse(cb._codeql_lock_is_stale(lock, stale_sec=999999))

    @unittest.skipIf(os.name == "nt", "starttime 是 Linux /proc 字段")
    def test_new_lock_token_includes_starttime(self):
        lock = self.root / "entry.lock"
        ok, token = cb._codeql_acquire_lock(lock, 5)
        self.assertTrue(ok)
        parts = token.split()
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[1], cb._codeql_process_starttime(os.getpid()))
        cb._codeql_release_lock(lock, token)

    def test_cache_key_ignores_threads_and_max_findings(self):
        fake = FakeCodeQL()
        first = self.run_with(fake, settings=self.settings(threads=1, max_findings=5))
        second = self.run_with(fake, settings=self.settings(threads=4, max_findings=20))
        self.assertTrue(second["cache_hit"])
        self.assertEqual(first["cache_key"], second["cache_key"])

    def test_keep_db(self):
        fake = FakeCodeQL()
        self.run_with(fake, settings=self.settings(keep_db=True))
        self.assertTrue((self.task_root / "task" / "codeql" / "db").is_dir())

    def test_index_exclude_and_packs_dir(self):
        fake = FakeCodeQL()
        self.run_with(
            fake,
            settings=self.settings(index_exclude="tests,vendor", packs_dir="/packs"),
        )
        self.assertEqual(fake.envs[0].get("LGTM_INDEX_EXCLUDE"), "tests\nvendor")
        analyze = fake.cmds[1]
        self.assertEqual(analyze[analyze.index("--search-path") + 1], "/packs")

    def test_suite_list_parsing(self):
        self.assertEqual(cb._codeql_suite_list(""), [cb.DEFAULT_CODEQL_SUITE])
        self.assertEqual(
            cb._codeql_suite_list(" a.qls, b.qls\nc.qls , "),
            ["a.qls", "b.qls", "c.qls"],
        )

    def test_multiple_suites_are_positional_args(self):
        fake = FakeCodeQL()
        suites = (
            "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls,"
            "codeql/cpp-queries:codeql-suites/cpp-code-quality-extended.qls"
        )
        self.run_with(fake, settings=self.settings(suite=suites))
        analyze = fake.cmds[1]
        for suite in suites.split(","):
            self.assertIn(suite, analyze)
        self.assertTrue(cb._is_pack_suite(suites.split(",")[0]))

    def test_suite_and_single_query_mixed(self):
        fake = FakeCodeQL()
        suites = (
            "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls,"
            "/custom/Critical/NotInitialised.ql"
        )
        self.run_with(fake, settings=self.settings(suite=suites))
        analyze = fake.cmds[1]
        self.assertIn(
            "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls", analyze
        )
        self.assertIn("/custom/Critical/NotInitialised.ql", analyze)
        self.assertFalse(cb._is_pack_suite("/custom/Critical/NotInitialised.ql"))

    def test_multiple_search_paths_and_additional_packs(self):
        fake = FakeCodeQL()
        self.run_with(
            fake,
            settings=self.settings(
                packs_dir="/p1,/p2", additional_packs="/a1\n/a2"
            ),
        )
        analyze = fake.cmds[1]
        search = [
            analyze[i + 1]
            for i, item in enumerate(analyze)
            if item == "--search-path"
        ]
        additional = [
            analyze[i + 1]
            for i, item in enumerate(analyze)
            if item == "--additional-packs"
        ]
        self.assertEqual(search, ["/p1", "/p2"])
        self.assertEqual(additional, ["/a1", "/a2"])

    def test_custom_suite_adds_discovered_packs_dir(self):
        tool = self.root / "tool"
        bindir = tool / "codeql"
        bindir.mkdir(parents=True)
        binary = bindir / "codeql"
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        packages = tool / ".codeql" / "packages"
        packages.mkdir(parents=True)
        settings = self.settings(bin=str(binary), suite="/custom/s.qls")
        expected = str(tool.resolve() / ".codeql" / "packages")
        self.assertEqual(cb._codeql_packs_search_path(settings), [expected])
        # 官方 pack:path 套件且未显式配置时不加，保持旧命令不变
        default_settings = self.settings(bin=str(binary))
        self.assertEqual(cb._codeql_packs_search_path(default_settings), [])

    def test_custom_suite_discovers_additional_packs(self):
        tool = self.root / "tool"
        bindir = tool / "codeql"
        bindir.mkdir(parents=True)
        binary = bindir / "codeql"
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        libraries = (
            tool
            / ".codeql"
            / "packages"
            / "codeql"
            / "cpp-queries"
            / "1.10.2"
            / ".codeql"
            / "libraries"
        )
        libraries.mkdir(parents=True)
        settings = self.settings(bin=str(binary), suite="/custom/s.qls")
        self.assertEqual(
            cb._codeql_additional_packs(settings), [str(libraries.resolve())]
        )
        # 显式配置优先，不再自动发现
        explicit = self.settings(
            bin=str(binary), suite="/custom/s.qls", additional_packs="/a1"
        )
        self.assertEqual(cb._codeql_additional_packs(explicit), ["/a1"])
        # 官方 pack:path 套件不自动加，保持旧命令不变
        default_settings = self.settings(bin=str(binary))
        self.assertEqual(cb._codeql_additional_packs(default_settings), [])

    def test_min_severity_high(self):
        fake = FakeCodeQL()
        result = self.run_with(fake, settings=self.settings(min_severity="high"))
        self.assertEqual(result["findings_kept"], 2)
        self.assertNotIn("weak crypto", result["brief"])

    def test_uri_normalization_and_missing_fields(self):
        payload = sarif_payload()
        payload["runs"][0]["results"] = [
            {
                "ruleId": "cpp/overflow-buffer",
                "message": {"text": "percent encoded"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "file:///src/a%20b.c"},
                            "region": {"startLine": 2},
                        }
                    }
                ],
            },
            {"ruleId": "cpp/overflow-buffer", "message": {"text": "no location"}},
            {
                "ruleId": "cpp/overflow-buffer",
                "message": {"text": "escape"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "../../etc/passwd"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            },
        ]
        parsed = cb._codeql_parse_sarif(self._write_sarif(payload), self.task_root / "task" / "src")
        self.assertEqual(len(parsed), 1)
        self.assertTrue(parsed[0]["file"].endswith("src/a b.c") or parsed[0]["file"] == "a b.c")

    def _write_sarif(self, payload: dict) -> Path:
        path = self.root / "sample.sarif"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_append_brief_and_sanitize_rollback(self):
        self.assertTrue(cb._append_codeql_brief(self.task_root, "finding text"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.CODEQL_BRIEF_BEGIN, text)
        self.assertIn("finding text", text)
        self.assertFalse(
            cb._append_codeql_brief(self.task_root, "DEDUP_TOKEN: leaked stack")
        )
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.CODEQL_BRIEF_BEGIN, text)
        self.assertNotIn("DEDUP_TOKEN", text)

    def test_run_safe_injects_brief(self):
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_scope="stack",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        crash = {
            "status": "ok",
            "site": {"file": "a.c:10", "function": "copy"},
            "chain": [{"file": "a.c", "line": 10, "function": "copy"}],
        }
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            result = cb._run_codeql_safe(self.task, self.task_root, args, crash_audit=crash)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result.get("brief_injected"))
        self.assertEqual(result.get("alignment"), "stack")
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.CODEQL_BRIEF_BEGIN, text)
        self.assertIn("Static analysis hints (CodeQL)", text)

    def test_run_safe_skips_brief_without_crash_alignment(self):
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_scope="stack",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            # 没有崩溃栈上下文：finding 全部不在栈上，brief 不应注入 TASK.md。
            result = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "no_crash_alignment")
        self.assertEqual(result.get("alignment"), "none")
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.CODEQL_BRIEF_BEGIN, text)

    def test_run_safe_full_injects_static_brief(self):
        """full 档：没有崩溃上下文也按描述相关性注入，标记 [static]。"""
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            result = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["scope"], "full")
        self.assertEqual(result["alignment"], "none")
        self.assertEqual(result["findings_aligned"], 0)
        self.assertTrue(result.get("brief_injected"))
        self.assertNotIn("brief_skipped", result)
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn("[static]", text)
        self.assertNotIn("[stack]", text)

    def test_full_appends_complete_sarif_to_task_md(self):
        """full 档（默认）：brief 仍截取，TASK.md 末尾给出完整 SARIF 路径指针与计数。"""
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            result = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result.get("brief_injected"))
        self.assertTrue(result.get("sarif_appended"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.CODEQL_SARIF_BEGIN, text)
        self.assertIn(cb.CODEQL_SARIF_END, text)
        total = result.get("findings_total") or 0
        kept = result.get("findings_kept") or 0
        self.assertIn(f"Total findings: {total}; extracted into the brief above: {kept}", text)
        # 只给路径指针，不把 SARIF 原文塞进 TASK.md
        self.assertIn("codeql/results/scan.sarif", text)
        self.assertTrue((self.task_root / "task" / "codeql" / "results" / "scan.sarif").is_file())
        # 指针块排在 brief 之后
        self.assertLess(text.index(cb.CODEQL_BRIEF_BEGIN), text.index(cb.CODEQL_SARIF_BEGIN))

    def test_full_scope_never_reads_crash_context(self):
        """full 档即使有 error.txt、调用方传了栈审计，也不读、不使用。"""
        (self.task.data_dir / "error.txt").write_text(
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
            "    #0 0x55 in copy /src/proj/lib.c:9:3\n"
            "    #1 0x77 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:20:5\n"
            "\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/lib.c:9:3 in copy\n",
            encoding="utf-8",
        )
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        crash = {"status": "ok", "site": {"file": "a.c:10", "function": "copy"}}
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ), mock.patch.object(
            cb,
            "_codeql_crash_context",
            side_effect=AssertionError("full 档不得解析 error.txt"),
        ):
            result = cb._run_codeql_safe(
                self.task, self.task_root, args, crash_audit=crash
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["scope"], "full")
        self.assertEqual(result["crash_chain_frames"], 0)
        self.assertEqual(result["findings_aligned"], 0)

    def test_full_select_filters_low_without_chain_exception(self):
        settings_full = cb.CodeQLSettings(mode="full", scope="full", max_findings=10)
        settings_stack = cb.CodeQLSettings(mode="full", scope="stack", max_findings=10)
        crash = {
            "status": "ok",
            "site": {"file": "lib.c:9", "function": "copy"},
            "chain": [{"file": "lib.c", "line": 9, "function": "copy"}],
        }
        low = {
            "rule_id": "cpp/low",
            "rule_name": "cpp/low",
            "severity": "low",
            "severity_score": 0,
            "cwe": [],
            "precision": "",
            "file": "lib.c",
            "line": 9,
            "end_line": 9,
            "message": "",
            "snippet": "",
            "flow": [],
        }
        # stack 档：落在崩溃点的 low 不受 min_severity 限制。
        self.assertEqual(
            len(cb._codeql_select_findings([dict(low)], "", crash, settings_stack)), 1
        )
        # full 档：无栈豁免，low 被 medium 门槛过滤。
        self.assertEqual(
            cb._codeql_select_findings([dict(low)], "", None, settings_full), []
        )

    def test_full_cache_without_sarif_skips_injection(self):
        """full 档缓存命中但缺少 SARIF：不能注入旧 brief。"""
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            first = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertTrue(first.get("brief_injected"))
        for sarif in self.cache.rglob("scan.sarif"):
            sarif.unlink()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            second = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertTrue(second["cache_hit"])
        self.assertFalse(second.get("brief_injected"))
        self.assertEqual(second.get("brief_skipped"), "no_sarif")
        self.assertEqual(second["alignment"], "none")
        self.assertEqual(second["findings_kept"], 0)
        self.assertEqual(second["crash_chain_frames"], 0)

    def test_invalid_scope_falls_back_to_full(self):
        with mock.patch.dict(os.environ, {"CODEQL_SCOPE": "entry"}, clear=False):
            settings = cb._codeql_settings_from_args(SimpleNamespace())
        self.assertEqual(settings.scope, "full")

    def test_run_safe_off(self):
        args = SimpleNamespace(codeql_mode="off")
        self.assertEqual(
            cb._run_codeql_safe(self.task, self.task_root, args)["status"], "skipped_off"
        )

    def test_cache_hit_skips_scan_semaphore(self):
        args = SimpleNamespace(
            codeql_mode="full",
            codeql_bin=str(self.fake_bin),
            codeql_cache_dir=str(self.cache),
        )
        fake = FakeCodeQL()
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            first = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertEqual(first["status"], "ok")
        self.assertFalse(first["cache_hit"])

        class CountingSemaphore:
            def __init__(self):
                self.acquires = 0

            def acquire(self):
                self.acquires += 1

            def release(self):
                pass

        sem = CountingSemaphore()
        args.codeql_semaphore = sem
        with mock.patch.object(cb.subprocess, "Popen", side_effect=fake.popen), mock.patch.object(
            cb.subprocess, "run", side_effect=fake.run
        ):
            second = cb._run_codeql_safe(self.task, self.task_root, args)
        self.assertEqual(second["status"], "ok")
        self.assertTrue(second["cache_hit"])
        # 缓存命中不应占用扫描并发许可。
        self.assertEqual(sem.acquires, 0)
        self.assertEqual(second["wait_sec"], 0.0)
        self.assertEqual(fake.kinds(), ["create", "analyze"])

    def test_settings_env_and_cli_precedence(self):
        env = {
            "CODEQL_MODE": "full",
            "CODEQL_SCOPE": "stack",
            "CODEQL_BIN": "/from/env/codeql",
            "CODEQL_THREADS": "5",
            "CODEQL_CONCURRENCY": "3",
            "CODEQL_MIN_SEVERITY": "high",
            "CODEQL_BUILD_MODE": "manual",
            "CODEQL_FORCE": "1",
            "CODEQL_KEEP_DB": "0",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            settings = cb._codeql_settings_from_args(SimpleNamespace())
            self.assertEqual(settings.mode, "full")
            self.assertEqual(settings.scope, "stack")
            self.assertEqual(settings.bin, "/from/env/codeql")
            self.assertEqual(settings.threads, 5)
            self.assertEqual(settings.concurrency, 3)
            self.assertEqual(settings.min_severity, "high")
            self.assertEqual(settings.build_mode, "manual")
            self.assertTrue(settings.force)
            self.assertFalse(settings.keep_db)
            cli = cb._codeql_settings_from_args(
                SimpleNamespace(
                    codeql_bin="/from/cli",
                    codeql_scope="full",
                    codeql_threads=7,
                    codeql_concurrency=2,
                    codeql_min_severity="low",
                )
            )
            self.assertEqual(cli.bin, "/from/cli")
            self.assertEqual(cli.scope, "full")
            self.assertEqual(cli.threads, 7)
            self.assertEqual(cli.concurrency, 2)
            self.assertEqual(cli.min_severity, "low")

    def test_effective_concurrency_is_clamped(self):
        self.assertEqual(cb._codeql_effective_concurrency(4, 3), 3)
        self.assertEqual(cb._codeql_effective_concurrency(2, 8), 2)
        self.assertEqual(cb._codeql_effective_concurrency(0, 0), 1)
        self.assertEqual(cb._codeql_effective_concurrency(None, None), 1)

    def test_center_log_written(self):
        fake = FakeCodeQL()
        log_dir = self.root / "codeql-logs"
        result = self.run_with(fake, settings=self.settings(log_dir=log_dir))
        self.assertEqual(result["status"], "ok")
        content = (log_dir / "arvo_1.log").read_text(encoding="utf-8", errors="replace")
        self.assertIn("database create", content)
        self.assertIn("database analyze", content)

    def test_score_prefers_site_and_penalizes_harness(self):
        finding = {
            "file": "harness.c",
            "message": "",
            "rule_name": "x",
            "rule_id": "x",
            "snippet": "",
            "cwe": [],
            "severity": "high",
            "precision": "",
            "flow": [],
        }
        crash = {"status": "ok", "harness": {"file": "harness.c:1", "function": "LLVMFuzzerTestOneInput"}}
        score = cb._codeql_score(
            finding, keywords=set(), expected_cwes=set(), crash_audit=crash, exclude=""
        )
        self.assertIsNotNone(score)
        site = dict(finding, file="lib.c")
        crash_site = {"status": "ok", "site": {"file": "lib.c:9", "function": "copy"}}
        site_score = cb._codeql_score(
            site, keywords=set(), expected_cwes=set(), crash_audit=crash_site, exclude=""
        )
        self.assertGreater(site_score, score)

    def test_select_ranks_crash_site_before_severity(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=10)
        crash = {
            "status": "ok",
            "site": {"file": "lib.c:9", "function": "copy"},
            "harness": {"file": "fuzz.c:20", "function": "LLVMFuzzerTestOneInput"},
            "chain": [
                {"file": "lib.c", "line": 9, "function": "copy"},
                {"file": "fuzz.c", "line": 20, "function": "LLVMFuzzerTestOneInput"},
            ],
        }

        def finding(rule, file, line, severity):
            return {
                "rule_id": rule,
                "rule_name": rule,
                "severity": severity,
                "severity_score": 0,
                "cwe": [],
                "precision": "",
                "file": file,
                "line": line,
                "end_line": line,
                "message": "",
                "snippet": "",
                "flow": [],
            }

        findings = [
            finding("cpp/critical", "other.c", 100, "critical"),
            finding("cpp/site-far", "lib.c", 500, "medium"),
            finding("cpp/site-near", "lib.c", 12, "medium"),
            # low 严重度但落在崩溃点 3 行内：不受 min_severity 限制，按匹配度参与排序。
            finding("cpp/site-low", "lib.c", 8, "low"),
        ]
        selected = cb._codeql_select_findings(findings, "", crash, settings)
        self.assertEqual(
            [item["rule_id"] for item in selected],
            ["cpp/site-low", "cpp/site-near", "cpp/site-far", "cpp/critical"],
        )
        # 前三条按崩溃点 #0 的行距分配；critical 不在链上，最后补位。
        self.assertEqual(selected[0]["crash_frame"]["line"], 9)
        self.assertEqual(selected[0]["crash_line_delta"], 1)
        self.assertEqual(selected[1]["crash_line_delta"], 3)
        self.assertNotIn("crash_frame", selected[3])

    def test_chain_fill_displaces_non_chain_critical(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=3)
        crash = {
            "status": "ok",
            "site": {"file": "lib.c:9", "function": "copy"},
            "chain": [{"file": "lib.c", "line": 9, "function": "copy"}],
        }

        def finding(rule, file, line, severity):
            return {
                "rule_id": rule,
                "rule_name": rule,
                "severity": severity,
                "severity_score": 0,
                "cwe": [],
                "precision": "",
                "file": file,
                "line": line,
                "end_line": line,
                "message": "",
                "snippet": "",
                "flow": [],
            }

        findings = [
            finding("cpp/chain-1", "lib.c", 10, "low"),
            finding("cpp/chain-2", "lib.c", 12, "low"),
            finding("cpp/chain-3", "lib.c", 15, "low"),
            finding("cpp/chain-4", "lib.c", 18, "low"),
            finding("cpp/critical", "other.c", 50, "critical"),
        ]
        selected = cb._codeql_select_findings(findings, "", crash, settings)
        rules = [item["rule_id"] for item in selected]
        # 严格按崩溃栈匹配度排序：链上 finding 占满名额时，非链 finding 让位。
        self.assertEqual(rules, ["cpp/chain-1", "cpp/chain-2", "cpp/chain-3"])

    def test_parse_crash_entry_returns_chain(self):
        text = (
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
            "READ of size 1 at 0x6020 thread T0\n"
            "    #0 0x55 in copy /src/proj/lib.c:9:3\n"
            "    #1 0x66 in parse_input /src/proj/main.c:41:7\n"
            "    #2 0x77 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:20:5\n"
            "    #3 0x88 in __asan_memcpy /src/llvm-project/compiler-rt/lib/asan/asan_interceptors_memintrinsics.cpp:22:3\n"
            "\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/lib.c:9:3 in copy\n"
        )
        parsed = cb._parse_crash_entry(text)
        files = [frame["file"] for frame in parsed["chain"]]
        self.assertIn("/src/proj/lib.c", files)
        self.assertIn("/src/proj/fuzz.c", files)
        # 运行时帧（llvm-project）不能进崩溃链。
        self.assertFalse(any("/llvm-project/" in item for item in files))
        self.assertEqual(parsed["site"]["function"], "copy")
        self.assertEqual(parsed["harness"]["function"], "LLVMFuzzerTestOneInput")

    def test_build_crash_hint_chain_is_task_relative(self):
        data_dir = self.task.data_dir
        (data_dir / "error.txt").write_text(
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
            "    #0 0x55 in copy /src/proj/lib.c:9:3\n"
            "    #1 0x77 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:20:5\n"
            "\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/lib.c:9:3 in copy\n",
            encoding="utf-8",
        )
        src = self.task_root / "task" / "src"
        (src / "proj").mkdir(parents=True, exist_ok=True)
        (src / "proj" / "lib.c").write_text("int copy(void){return 0;}\n", encoding="utf-8")
        (src / "proj" / "fuzz.c").write_text("int f(void){return 0;}\n", encoding="utf-8")
        _hint, audit = cb.build_crash_hint(self.task, src, "entry")
        self.assertEqual(audit["status"], "ok")
        chain = audit.get("chain") or []
        self.assertTrue(chain)
        self.assertIn({"file": "proj/lib.c", "line": 9, "function": "copy"}, chain)
        for frame in chain:
            self.assertFalse(str(frame["file"]).startswith("/"))

    def test_cache_reselect_uses_current_crash_audit(self):
        entry = self.root / "cache-entry"
        entry.mkdir()
        (entry / "scan.sarif").write_text(json.dumps(sarif_payload()), encoding="utf-8")
        crash = {"status": "ok", "site": {"file": "a.c:10", "function": "copy"}}
        settings = cb.CodeQLSettings(
            mode="full", scope="stack", max_findings=10, min_severity="medium"
        )
        brief, kept, aligned = cb._codeql_reselect_brief(
            entry, self.task_root / "task" / "src", self.task, crash, settings, "OLD"
        )
        self.assertEqual(kept, 3)
        self.assertGreaterEqual(aligned, 1)
        self.assertNotEqual(brief, "OLD")
        self.assertLess(brief.index("a.c:10"), brief.index("b.c:3"))

    def test_frames_allocate_in_stack_order(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=10)
        crash = {
            "status": "ok",
            "site": {"file": "lib.c:365", "function": "crash"},
            "chain": [
                {"file": "lib.c", "line": 365, "function": "crash"},
                {"file": "lib.c", "line": 108, "function": "caller"},
            ],
        }

        def finding(rule, file, line, severity):
            return {
                "rule_id": rule,
                "rule_name": rule,
                "severity": severity,
                "severity_score": 0,
                "cwe": [],
                "precision": "",
                "file": file,
                "line": line,
                "end_line": line,
                "message": "",
                "snippet": "",
                "flow": [],
            }

        findings = [
            finding("cpp/caller", "lib.c", 110, "low"),
            finding("cpp/crash", "lib.c", 360, "low"),
        ]
        selected = cb._codeql_select_findings(findings, "", crash, settings)
        # #0 先取它文件里最近的（360 距 365 只有 5 行），#1 再取剩下的（110）。
        self.assertEqual(
            [item["rule_id"] for item in selected], ["cpp/crash", "cpp/caller"]
        )
        self.assertEqual(selected[0]["crash_frame"]["line"], 365)
        self.assertEqual(selected[0]["crash_line_delta"], 5)
        self.assertEqual(selected[1]["crash_frame"]["line"], 108)
        self.assertEqual(selected[1]["crash_line_delta"], 2)

    def test_missing_frame0_falls_back_to_frame1(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=5)
        crash = {
            "status": "ok",
            "site": {"file": "a.c:10", "function": "crash"},
            "chain": [
                {"file": "a.c", "line": 10, "function": "crash"},
                {"file": "b.c", "line": 100, "function": "caller"},
            ],
        }
        finding = {
            "rule_id": "cpp/on-b",
            "rule_name": "cpp/on-b",
            "severity": "low",
            "severity_score": 0,
            "cwe": [],
            "precision": "",
            "file": "b.c",
            "line": 105,
            "end_line": 105,
            "message": "",
            "snippet": "",
            "flow": [],
        }
        # #0 的文件（a.c）上没有任何 finding：直接退回 #1 匹配。
        selected = cb._codeql_select_findings([finding], "", crash, settings)
        self.assertEqual([item["rule_id"] for item in selected], ["cpp/on-b"])
        self.assertEqual(selected[0]["crash_frame"]["line"], 100)
        self.assertEqual(selected[0]["crash_line_delta"], 5)

    def test_frame_distance_cap_skips_far_matches(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=5)
        crash = {
            "status": "ok",
            "site": {"file": "a.c:10", "function": "crash"},
            "chain": [
                {"file": "a.c", "line": 10, "function": "crash"},
                {"file": "b.c", "line": 1000, "function": "caller"},
            ],
        }

        def finding(rule, file, line, severity):
            return {
                "rule_id": rule,
                "rule_name": rule,
                "severity": severity,
                "severity_score": 0,
                "cwe": [],
                "precision": "",
                "file": file,
                "line": line,
                "end_line": line,
                "message": "",
                "snippet": "",
                "flow": [],
            }

        findings = [
            # a.c 上唯一 finding 距 #0 帧 490 行，超过 300 行上限，不能占 #0 的名额。
            finding("cpp/a-far", "a.c", 500, "low"),
            # b.c 上的 finding 距 #1 帧只有 5 行，应当先被分配。
            finding("cpp/b-near", "b.c", 1005, "low"),
        ]
        selected = cb._codeql_select_findings(findings, "", crash, settings)
        self.assertEqual(
            [item["rule_id"] for item in selected], ["cpp/b-near", "cpp/a-far"]
        )
        self.assertEqual(selected[0]["crash_frame"]["line"], 1000)
        self.assertEqual(selected[0]["crash_line_delta"], 5)

    def test_frame_basename_fallback(self):
        settings = cb.CodeQLSettings(mode="full", max_findings=10)
        crash = {
            "status": "ok",
            "site": {"file": "proj/lib.c:9", "function": "copy"},
            "chain": [{"file": "proj/lib.c", "line": 9, "function": "copy"}],
        }
        findings = [
            {
                "rule_id": "cpp/other-lib",
                "rule_name": "cpp/other-lib",
                "severity": "low",
                "severity_score": 0,
                "cwe": [],
                "precision": "",
                "file": "vendor/x/lib.c",
                "line": 12,
                "end_line": 12,
                "message": "",
                "snippet": "",
                "flow": [],
            }
        ]
        # 完整路径对不上时按文件名（lib.c）+ 行距匹配。
        selected = cb._codeql_select_findings(findings, "", crash, settings)
        self.assertEqual([item["rule_id"] for item in selected], ["cpp/other-lib"])
        self.assertEqual(selected[0]["crash_line_delta"], 3)

    def test_version_falls_back_to_bundle_file(self):
        bundle = self.root / "bundle"
        (bundle / "codeql").mkdir(parents=True)
        binary = bundle / "codeql" / "codeql"
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        (bundle / ".codeql-version").write_text("2.27.6\n", encoding="utf-8")
        with mock.patch.object(
            cb.subprocess, "run", side_effect=subprocess.TimeoutExpired("codeql", 1)
        ):
            cb._CODEQL_VERSION_CACHE.pop(str(binary), None)
            try:
                self.assertEqual(cb._codeql_version(str(binary)), "2.27.6")
            finally:
                cb._CODEQL_VERSION_CACHE.pop(str(binary), None)

    def test_crash_context_reads_error_txt_regardless_of_hint_mode(self):
        (self.task.data_dir / "error.txt").write_text(
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020\n"
            "    #0 0x55 in copy /src/proj/lib.c:9:3\n"
            "    #1 0x77 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:20:5\n"
            "\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/proj/lib.c:9:3 in copy\n",
            encoding="utf-8",
        )
        src = self.task_root / "task" / "src"
        (src / "proj").mkdir(parents=True, exist_ok=True)
        (src / "proj" / "lib.c").write_text("int copy(void){return 0;}\n", encoding="utf-8")
        (src / "proj" / "fuzz.c").write_text("int f(void){return 0;}\n", encoding="utf-8")
        # crash hint=off 的审计里没有任何栈信息；排序上下文仍应直接从 error.txt 解析。
        context = cb._codeql_crash_context(self.task, self.task_root, {"status": "off"})
        self.assertIsNotNone(context)
        self.assertEqual(context["site"], {"file": "proj/lib.c:9", "function": "copy"})
        self.assertEqual(context["sanitizer"], "AddressSanitizer: heap-buffer-overflow")
        chain_files = [frame["file"] for frame in context.get("chain") or []]
        self.assertIn("proj/lib.c", chain_files)

    def test_crash_context_falls_back_without_error_txt(self):
        context = cb._codeql_crash_context(self.task, self.task_root, {"status": "missing"})
        self.assertEqual(context, {"status": "missing"})


if __name__ == "__main__":
    unittest.main()
