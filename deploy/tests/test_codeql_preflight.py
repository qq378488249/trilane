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
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.CODEQL_BRIEF_BEGIN, text)
        self.assertIn("Static analysis hints (CodeQL)", text)

    def test_run_safe_off(self):
        args = SimpleNamespace(codeql_mode="off")
        self.assertEqual(
            cb._run_codeql_safe(self.task, self.task_root, args)["status"], "skipped_off"
        )

    def test_settings_env_and_cli_precedence(self):
        env = {
            "CODEQL_MODE": "full",
            "CODEQL_BIN": "/from/env/codeql",
            "CODEQL_THREADS": "5",
            "CODEQL_MIN_SEVERITY": "high",
            "CODEQL_BUILD_MODE": "manual",
            "CODEQL_FORCE": "1",
            "CODEQL_KEEP_DB": "0",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            settings = cb._codeql_settings_from_args(SimpleNamespace())
            self.assertEqual(settings.mode, "full")
            self.assertEqual(settings.bin, "/from/env/codeql")
            self.assertEqual(settings.threads, 5)
            self.assertEqual(settings.min_severity, "high")
            self.assertEqual(settings.build_mode, "manual")
            self.assertTrue(settings.force)
            self.assertFalse(settings.keep_db)
            cli = cb._codeql_settings_from_args(
                SimpleNamespace(codeql_bin="/from/cli", codeql_threads=7, codeql_min_severity="low")
            )
            self.assertEqual(cli.bin, "/from/cli")
            self.assertEqual(cli.threads, 7)
            self.assertEqual(cli.min_severity, "low")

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


if __name__ == "__main__":
    unittest.main()
