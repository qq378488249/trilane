"""Joern 预检的单元测试（不依赖 Docker、真实 Joern 或数据集）。

跑法：

    python -m pytest deploy/tests/test_joern_preflight.py -q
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


DESCRIPTION = "heap buffer overflow in match when regexec processes pmatch"

METHODS = [
    ("LLVMFuzzerTestOneInput", "magic_fuzzer.cc", 49, 54),
    ("magic_buffer", "file/src/magic.c", 536, 551),
    ("file_buffer", "file/src/funcs.c", 200, 260),
    ("file_softmagic", "file/src/softmagic.c", 100, 120),
    ("match", "file/src/softmagic.c", 162, 402),
    ("helper", "a.c", 1, 5),
    ("helper", "b.c", 1, 5),
    ("other_fn", "unrelated/other.c", 10, 20),
]

CALLS = [
    ("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "magic_buffer", 52),
    ("file/src/magic.c", "magic_buffer", "file_buffer", 547),
    ("file/src/funcs.c", "file_buffer", "file_softmagic", 254),
    ("file/src/softmagic.c", "file_softmagic", "match", 108),
    ("file/src/softmagic.c", "match", "regexec", 365),
    ("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "<unresolvedFoo>", 53),
    ("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "helper", 54),
]

FILES = [
    "magic_fuzzer.cc",
    "file/src/magic.c",
    "file/src/funcs.c",
    "file/src/softmagic.c",
    "a.c",
    "b.c",
    "unrelated/other.c",
]


def make_task(root: Path, description: str = DESCRIPTION):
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
    (src / "magic_fuzzer.cc").write_text(
        "extern \"C\" int LLVMFuzzerTestOneInput(unsigned char *d, int n) { return 0; }\n",
        encoding="utf-8",
    )
    (task_root / "task" / "TASK.md").write_text("BASE OBJECTIVE\n", encoding="utf-8")
    return task_root


class FakeProc:
    """Popen 兼容的假子进程。"""

    def __init__(self, cmd, owner):
        self.cmd = list(cmd)
        self.args = list(cmd)
        self.returncode = 0
        self.pid = 424242
        self._timeout_raised = False
        self._timeout_pending = bool(owner.timeout) and len(owner.cmds) == 0
        owner.cmds.append(self.cmd)
        owner.envs.append(dict(owner.last_env or {}))
        lines = ("$ " + " ".join(cmd) + "\n").encode("utf-8")
        if "--script" in cmd:
            if owner.fail_index:
                self.returncode = 4
                lines += b"index exploded\n"
            elif not self._timeout_pending:
                params = {}
                for i, item in enumerate(cmd):
                    if item == "--param" and i + 1 < len(cmd):
                        key, _, value = cmd[i + 1].partition("=")
                        params[key] = value
                outdir = Path(params.get("outdir", "."))
                key = params.get("key", "index")
                outdir.mkdir(parents=True, exist_ok=True)
                (outdir / f"{key}.files.tsv").write_text(
                    "\n".join(owner.files) + "\n", encoding="utf-8"
                )
                (outdir / f"{key}.methods.tsv").write_text(
                    "\n".join("\t".join(str(x) for x in row) for row in owner.methods)
                    + "\n",
                    encoding="utf-8",
                )
                (outdir / f"{key}.calls.tsv").write_text(
                    "\n".join("\t".join(str(x) for x in row) for row in owner.calls)
                    + "\n",
                    encoding="utf-8",
                )
                if owner.pointer_calls is not None:
                    (outdir / f"{key}.pointercalls.tsv").write_text(
                        "\n".join(
                            "\t".join(str(x) for x in row)
                            for row in owner.pointer_calls
                        )
                        + ("\n" if owner.pointer_calls else ""),
                        encoding="utf-8",
                    )
        elif "--language" in cmd:
            if owner.fail_parse:
                self.returncode = 5
                lines += b"parse exploded\n"
            elif not self._timeout_pending:
                out = Path(cmd[cmd.index("--output") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(b"CPG-BYTES")
        else:
            self.returncode = 1
        self.stdout = io.BytesIO(lines)

    def wait(self, timeout=None):
        if self._timeout_pending and not self._timeout_raised:
            self._timeout_raised = True
            raise subprocess.TimeoutExpired(self.cmd, timeout or 1)
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class FakeJoern:
    def __init__(
        self,
        methods=None,
        calls=None,
        files=None,
        pointer_calls=None,
        fail_parse=False,
        fail_index=False,
        timeout=False,
        version="joern 4.0.713",
    ):
        self.methods = list(METHODS if methods is None else methods)
        self.calls = list(CALLS if calls is None else calls)
        self.files = list(FILES if files is None else files)
        self.pointer_calls = (
            None if pointer_calls is None else list(pointer_calls)
        )
        self.fail_parse = fail_parse
        self.fail_index = fail_index
        self.timeout = timeout
        self.version = version
        self.cmds: list[list[str]] = []
        self.envs: list[dict] = []
        self.last_env = None

    def popen(self, cmd, **kwargs):
        self.last_env = dict(kwargs.get("env") or {})
        return FakeProc(cmd, self)

    def run(self, cmd, **kwargs):
        if "--version" in cmd:
            if self.version is None:
                return SimpleNamespace(
                    stdout="",
                    stderr="No java installations was detected\n",
                    returncode=1,
                )
            return SimpleNamespace(
                stdout=self.version + "\n", stderr="", returncode=0
            )
        raise AssertionError(f"unexpected subprocess.run: {cmd}")


class _TwoPassFakeJoern(FakeJoern):
    """第一次建库（普通源码树）不含 harness 入口；第二次（staging）才含入口。"""

    def __init__(self):
        super().__init__(
            methods=[("core", "lib/core.c", 1, 5)], calls=[], files=["lib/core.c"]
        )
        self.parses = 0

    def popen(self, cmd, **kwargs):
        if "--language" in cmd:
            self.parses += 1
            if self.parses >= 2:
                self.methods = [
                    ("LLVMFuzzerTestOneInput", "tests/fuzzer.c", 10, 30),
                    ("core", "lib/core.c", 1, 5),
                    ("sink", "lib/deep.c", 1, 9),
                ]
                self.calls = [
                    ("tests/fuzzer.c", "LLVMFuzzerTestOneInput", "sink", 20),
                    ("lib/deep.c", "sink", "core", 2),
                ]
                self.files = ["lib/core.c", "lib/deep.c", "tests/fuzzer.c"]
        return super().popen(cmd, **kwargs)


class JoernPreflightTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.task = make_task(self.root)
        self.task_root = make_task_root(self.root)
        self.cache = self.root / "cache"
        self.fake_bin = self.root / "fake-joern-parse"
        self.fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        self.fake_repl = self.root / "fake-joern"
        self.fake_repl.write_text("#!/bin/sh\n", encoding="utf-8")
        self.script = self.root / "joern_index.sc"
        self.script.write_text("// script v1\n", encoding="utf-8")
        cb._JOERN_VERSION_CACHE.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def settings(self, **kwargs):
        base = {
            "mode": "full",
            "scope": "full",
            "bin": str(self.fake_bin),
            "repl_bin": str(self.fake_repl),
            "script": str(self.script),
            "cache_dir": self.cache,
            "max_findings": 10,
            "heap_mb": 512,
        }
        base.update(kwargs)
        return cb.JoernSettings(**base)

    def run_with(self, fake: FakeJoern, settings=None, crash_audit=None):
        with mock.patch.object(
            cb.subprocess, "Popen", side_effect=fake.popen
        ), mock.patch.object(cb.subprocess, "run", side_effect=fake.run):
            return cb._joern_run_preflight(
                self.task,
                self.task_root,
                settings or self.settings(),
                log=lambda _msg: None,
                crash_audit=crash_audit,
            )

    def run_safe_with(self, fake: FakeJoern, args, crash_audit=None):
        with mock.patch.object(
            cb.subprocess, "Popen", side_effect=fake.popen
        ), mock.patch.object(cb.subprocess, "run", side_effect=fake.run):
            return cb._run_joern_safe(
                self.task, self.task_root, args, crash_audit=crash_audit
            )

    # ------------------------------ 入口收敛 ------------------------------ #

    def _multi_entry_methods(self):
        return [
            ("LLVMFuzzerTestOneInput", "proj/tools/ftfuzzer/ftfuzzer.cc", 171, 313),
            ("LLVMFuzzerTestOneInput", "proj/tools/ftfuzzer/rasterfuzzer.cc", 46, 126),
            ("handle_face", "proj/src/base/ftobjs.c", 100, 140),
            ("handle_raster", "proj/src/raster/raster.c", 10, 20),
        ]

    def _multi_entry_calls(self):
        return [
            ("proj/tools/ftfuzzer/ftfuzzer.cc", "LLVMFuzzerTestOneInput", "handle_face", 200),
            ("proj/tools/ftfuzzer/rasterfuzzer.cc", "LLVMFuzzerTestOneInput", "handle_raster", 60),
        ]

    @staticmethod
    def _as_methods(rows):
        return [
            {"name": name, "file": file, "line": line, "line_end": end}
            for name, file, line, end in rows
        ]

    @staticmethod
    def _as_calls(rows):
        return [
            {"caller_file": file, "caller": caller, "callee": callee, "line": line}
            for file, caller, callee, line in rows
        ]

    def test_entry_converges_with_canonical_fuzzer(self):
        methods = self._as_methods(self._multi_entry_methods())
        calls = self._as_calls(self._multi_entry_calls())
        settings = self.settings()
        # 无 canonical 名：两个入口都作为起点
        loose = cb._joern_analyze_index(methods, calls, settings, "", None)
        self.assertEqual(len(loose["entries"]), 2)
        self.assertIn("handle_raster", {x["name"] for x in loose["selected"]})
        # canonical=ftfuzzer：只保留 ftfuzzer.cc 的入口
        pinned = cb._joern_analyze_index(
            methods, calls, settings, "", None, ["ftfuzzer"]
        )
        self.assertEqual(
            [e["file"] for e in pinned["entries"]], ["proj/tools/ftfuzzer/ftfuzzer.cc"]
        )
        names = {x["name"] for x in pinned["selected"]}
        self.assertIn("handle_face", names)
        self.assertNotIn("handle_raster", names)

    def test_entry_converges_from_seed_manifest(self):
        seeds = self.task_root / "task" / "seeds"
        seeds.mkdir(parents=True, exist_ok=True)
        (seeds / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["rasterfuzzer"]}), encoding="utf-8"
        )
        fake = FakeJoern(
            methods=self._multi_entry_methods(),
            calls=self._multi_entry_calls(),
            files=["proj/tools/ftfuzzer/ftfuzzer.cc", "proj/tools/ftfuzzer/rasterfuzzer.cc",
                   "proj/src/base/ftobjs.c", "proj/src/raster/raster.c"],
        )
        args = SimpleNamespace(
            joern_mode="full",
            joern_scope="full",
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
        )
        result = self.run_safe_with(fake, args)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(
            [e["file"] for e in result["entries"]],
            ["proj/tools/ftfuzzer/rasterfuzzer.cc"],
        )
        brief = (self.task_root / "task" / "joern" / "JOERN_BRIEF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("handle_raster", brief)
        self.assertNotIn("handle_face", brief)

    # ------------------------------ 基础行为 ------------------------------ #

    def test_off_is_noop(self):
        result = cb._joern_run_preflight(
            self.task, self.task_root, self.settings(mode="off"), log=lambda _m: None
        )
        self.assertEqual(result["status"], "skipped_off")
        self.assertFalse((self.task_root / "task" / "joern").exists())

    def test_settings_precedence_and_validation(self):
        with mock.patch.dict(
            os.environ,
            {
                "JOERN_MODE": "off",
                "JOERN_SCOPE": "stack",
                "JOERN_MAX_DEPTH": "3",
                "JOERN_LANGUAGE": "cpp",
            },
            clear=False,
        ):
            settings = cb._joern_settings_from_args(SimpleNamespace(joern_mode="full"))
        self.assertEqual(settings.mode, "full")  # CLI 覆盖 env
        self.assertEqual(settings.scope, "stack")  # env
        self.assertEqual(settings.max_depth, 3)
        self.assertEqual(settings.language, "c")  # 非 c 强制回落
        bad = cb._joern_settings_from_args(SimpleNamespace(joern_scope="entry"))
        self.assertEqual(bad.scope, "full")
        bad_mode = cb._joern_settings_from_args(SimpleNamespace(joern_mode="wat"))
        self.assertEqual(bad_mode.mode, "off")

    def test_success_full_scope(self):
        fake = FakeJoern()
        result = self.run_with(fake)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(fake.cmds), 2)
        parse_cmd, index_cmd = fake.cmds
        self.assertEqual(parse_cmd[0], str(self.fake_bin))
        self.assertIn("-J-Xmx512m", parse_cmd)
        self.assertIn("--language", parse_cmd)
        self.assertEqual(parse_cmd[parse_cmd.index("--language") + 1], "c")
        self.assertEqual(index_cmd[0], str(self.fake_repl))
        self.assertIn("--script", index_cmd)
        self.assertEqual(index_cmd[index_cmd.index("--script") + 1], str(self.script))
        self.assertIn("key=index", index_cmd)
        self.assertEqual(result["joern_version"], "4.0.713")
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["name"], "LLVMFuzzerTestOneInput")
        self.assertEqual(result["entries"][0]["file"], "magic_fuzzer.cc")
        # 入口 + magic_buffer + file_buffer + file_softmagic + match
        self.assertEqual(result["reachable_methods"], 5)
        self.assertEqual(result["max_hop"], 4)
        self.assertEqual(result["ambiguous_calls"], 1)
        self.assertEqual(result["scope"], "full")
        self.assertEqual(result["alignment"], "none")
        self.assertEqual(result["findings_aligned"], 0)
        self.assertEqual(result["findings_kept"], 5)
        brief = result["brief"]
        self.assertIn("## Static analysis hints (Joern call graph)", brief)
        self.assertIn("[static]", brief)
        self.assertNotIn("[stack]", brief)
        self.assertIn("`match`", brief)
        self.assertIn("`file_softmagic`", brief)
        self.assertNotIn("other_fn", brief)
        self.assertNotIn("helper", brief)
        # 入口文件被降权，不排在第一位
        self.assertTrue((self.task_root / "task" / "joern" / "JOERN_BRIEF.md").is_file())
        meta = json.loads(
            (self.task_root / "task" / "joern" / "results" / "analysis.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(meta["status"], "ok")
        self.assertEqual(meta["reachable_methods"], 5)
        self.assertEqual(len(meta["selected"]), 5)
        self.assertTrue((self.task_root / "task" / "joern" / "logs" / "joern.log").is_file())
        # 默认不留 CPG
        self.assertFalse((self.task_root / "task" / "joern" / "cpg").exists())

    def test_keep_cpg(self):
        fake = FakeJoern()
        self.run_with(fake, settings=self.settings(keep_cpg=True))
        self.assertTrue((self.task_root / "task" / "joern" / "cpg" / "cpg.bin").is_file())

    def test_ranking_puts_entry_file_last_and_keyword_before_baseline(self):
        fake = FakeJoern()
        with mock.patch.object(
            cb.subprocess, "Popen", side_effect=fake.popen
        ), mock.patch.object(cb.subprocess, "run", side_effect=fake.run):
            result = cb._joern_run_preflight(
                self.task, self.task_root, self.settings(cache_dir=None), log=lambda _m: None
            )
        selected = result["brief"]
        names = [line for line in selected.splitlines() if line[:1].isdigit()]
        self.assertTrue(names)
        self.assertIn("match", names[0] + (names[1] if len(names) > 1 else ""))
        self.assertNotIn("LLVMFuzzerTestOneInput", names[0])
        # 入口文件本身排在最后
        self.assertIn("LLVMFuzzerTestOneInput", names[-1])

    def test_depth_limit(self):
        fake = FakeJoern()
        result = self.run_with(fake, settings=self.settings(max_depth=2))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["reachable_methods"], 3)
        self.assertEqual(result["max_hop"], 2)
        self.assertNotIn("file_softmagic", result["brief"])
        self.assertNotIn("`match`", result["brief"])

    def test_exclude_blocks_expansion(self):
        fake = FakeJoern()
        result = self.run_with(
            fake, settings=self.settings(exclude="magic.c"), crash_audit=None
        )
        self.assertEqual(result["status"], "ok")
        # magic_buffer 命中排除路径：记录可达但不再展开
        self.assertEqual(result["reachable_methods"], 2)
        self.assertNotIn("magic_buffer", result["brief"])
        self.assertNotIn("file_buffer", result["brief"])

    def test_same_file_bridge_preferred(self):
        methods = [
            ("LLVMFuzzerTestOneInput", "h.cc", 1, 3),
            ("wrapper", "x.c", 1, 10),
            ("samefn", "x.c", 20, 30),
            ("samefn", "y.c", 20, 30),
        ]
        calls = [
            ("h.cc", "LLVMFuzzerTestOneInput", "wrapper", 2),
            ("x.c", "wrapper", "samefn", 5),
        ]
        fake = FakeJoern(methods=methods, calls=calls, files=["h.cc", "x.c", "y.c"])
        result = self.run_with(fake, settings=self.settings(max_findings=10))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["ambiguous_calls"], 0)
        self.assertEqual(result["reachable_methods"], 3)
        self.assertEqual(result["findings_kept"], 3)
        self.assertIn("x.c:20", result["brief"])
        self.assertNotIn("y.c:20", result["brief"])

    def test_multiple_same_file_candidates_are_ambiguous(self):
        methods = [
            ("LLVMFuzzerTestOneInput", "h.cc", 1, 3),
            ("dup", "x.c", 10, 12),
            ("dup", "x.c", 20, 22),
        ]
        calls = [("h.cc", "LLVMFuzzerTestOneInput", "dup", 2)]
        fake = FakeJoern(methods=methods, calls=calls, files=["h.cc", "x.c"])
        result = self.run_with(fake)
        self.assertEqual(result["ambiguous_calls"], 1)
        self.assertEqual(result["reachable_methods"], 1)

    def test_parse_index_supports_three_and_four_columns(self):
        results = self.root / "tsv"
        results.mkdir()
        (results / "files.tsv").write_text("./a.c\nb.c\n", encoding="utf-8")
        (results / "methods.tsv").write_text(
            "entry\ta.c\t1\t5\nother\tb.c\t7\t9\n", encoding="utf-8"
        )
        (results / "calls.tsv").write_text(
            "a.c\tentry\tother\n./a.c\tentry\tfoo\t12\nbadrow\n", encoding="utf-8"
        )
        files, methods, calls = cb._joern_parse_index(results)
        self.assertEqual(files, ["a.c", "b.c"])
        self.assertEqual(methods[0]["file"], "a.c")
        self.assertEqual(methods[0]["line_end"], 5)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["line"], 0)
        self.assertEqual(calls[1]["line"], 12)
        self.assertEqual(calls[1]["caller_file"], "a.c")

    def test_parse_pointercalls_supports_four_columns(self):
        results = self.root / "tsv-pc"
        results.mkdir()
        (results / "pointercalls.tsv").write_text(
            "./a.c\tcaller\t12\tclazz->init_face\n"
            "a.c\tcaller\t13\t(driver)->load_glyph\n"
            "badrow\n"
            "a.c\tcaller\t0\t\n",
            encoding="utf-8",
        )
        rows = cb._joern_parse_pointercalls(results)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["caller_file"], "a.c")
        self.assertEqual(rows[0]["expr"], "clazz->init_face")
        self.assertEqual(rows[1]["line"], 13)

    def test_indirect_bridge_uses_function_pointer_table(self):
        methods = [
            ("LLVMFuzzerTestOneInput", "h.cc", 1, 10),
            ("open_face", "a.c", 1, 20),
            ("driver_init", "b.c", 1, 10),
            ("driver_load", "b.c", 20, 30),
            ("sink", "b.c", 40, 50),
        ]
        calls = [
            ("h.cc", "LLVMFuzzerTestOneInput", "open_face", 5),
            ("b.c", "driver_init", "driver_load", 8),
            ("b.c", "driver_load", "sink", 22),
        ]
        pointer_calls = [
            {
                "caller_file": "a.c",
                "caller": "open_face",
                "line": 12,
                "expr": "clazz->init_face",
            }
        ]
        hints = {
            "fields": {"init_face": ["driver_init"]},
            "file_callbacks": {},
        }
        analysis = cb._joern_analyze_index(
            self._as_methods(methods),
            self._as_calls(calls),
            self.settings(),
            "",
            None,
            pointer_calls=pointer_calls,
            indirect_hints=hints,
        )
        self.assertEqual(analysis["indirect_edges"], 1)
        self.assertEqual(analysis["indirect_reachable"], 3)
        names = {item["name"]: item for item in analysis["selected"]}
        self.assertIn("driver_init", names)
        self.assertTrue(names["driver_init"]["indirect"])
        self.assertIn("sink", names)

    def test_indirect_bridge_without_hints_uses_file_callbacks_and_tokens(self):
        methods = [
            ("LLVMFuzzerTestOneInput", "h.cc", 1, 10),
            ("run_parser", "p.c", 1, 20),
            ("parse_reset", "p.c", 30, 40),
            ("cff_glyph_load", "g.c", 1, 20),
            ("sink", "s.c", 1, 10),
        ]
        calls = [
            ("h.cc", "LLVMFuzzerTestOneInput", "run_parser", 5),
            ("p.c", "parse_reset", "sink", 35),
        ]
        pointer_calls = [
            {
                "caller_file": "p.c",
                "caller": "run_parser",
                "line": 10,
                "expr": "field->reader",
            },
            {
                "caller_file": "h.cc",
                "caller": "LLVMFuzzerTestOneInput",
                "line": 6,
                "expr": "driver->load_glyph",
            },
        ]
        hints = {
            "fields": {},
            "file_callbacks": {"p.c": ["parse_reset"]},
        }
        analysis = cb._joern_analyze_index(
            self._as_methods(methods),
            self._as_calls(calls),
            self.settings(),
            "",
            None,
            pointer_calls=pointer_calls,
            indirect_hints=hints,
        )
        names = {item["name"] for item in analysis["selected"]}
        self.assertIn("parse_reset", names)
        self.assertIn("sink", names)
        self.assertIn("cff_glyph_load", names)

    def test_indirect_bridge_can_be_disabled(self):
        methods = [
            ("LLVMFuzzerTestOneInput", "h.cc", 1, 10),
            ("open_face", "a.c", 1, 20),
            ("driver_init", "b.c", 1, 10),
        ]
        calls = [("h.cc", "LLVMFuzzerTestOneInput", "open_face", 5)]
        analysis = cb._joern_analyze_index(
            self._as_methods(methods),
            self._as_calls(calls),
            self.settings(indirect_bridge=False),
            "",
            None,
            pointer_calls=[
                {
                    "caller_file": "a.c",
                    "caller": "open_face",
                    "line": 12,
                    "expr": "clazz->init_face",
                }
            ],
            indirect_hints={
                "fields": {"init_face": ["driver_init"]},
                "file_callbacks": {},
            },
        )
        self.assertEqual(analysis["indirect_edges"], 0)
        self.assertEqual(analysis["reachable_methods"], 2)

    def test_extract_indirect_hints_from_macros_and_assignments(self):
        src = self.root / "macros"
        (src / "inc").mkdir(parents=True)
        (src / "inc" / "defs.h").write_text(
            "#define DEFINE_TABLE(class_, init_face_) \\\n"
            "  const X class_ = { init_face_ };\n"
            "#define CB(name_) { cb_ ## name_ }\n"
            "#define LITERAL_CB { reader_fn }\n"
            "#define MY_INIT my_init\n",
            encoding="utf-8",
        )
        (src / "impl.c").write_text(
            "DEFINE_TABLE(my_class, MY_INIT)\n"
            "void f(void) { obj->done = my_done; }\n",
            encoding="utf-8",
        )
        (src / "tokens.h").write_text(
            "CB(blend)\n", encoding="utf-8"
        )
        files = ["inc/defs.h", "impl.c", "tokens.h"]
        method_names = {"my_init", "cb_blend", "reader_fn", "my_done"}
        hints = cb._joern_extract_indirect_hints(src, files, method_names)
        self.assertEqual(hints["fields"].get("init_face"), ["my_init"])
        self.assertEqual(hints["fields"].get("done"), ["my_done"])
        callbacks = set(hints["file_callbacks"].get("inc/defs.h", []))
        self.assertIn("reader_fn", callbacks)
        self.assertIn("cb_blend", callbacks)

    def test_extract_indirect_hints_ignores_missing_or_oversize_files(self):
        src = self.root / "empty-src"
        src.mkdir()
        hints = cb._joern_extract_indirect_hints(
            src, ["missing.c", "../escape.c"], {"fn"}
        )
        self.assertEqual(hints, {"fields": {}, "file_callbacks": {}})

    def test_preflight_persists_pointercalls_and_bridges_indirect_edges(self):
        src = self.task_root / "task" / "src"
        (src / "a.c").write_text("void open_face(void){}\n", encoding="utf-8")
        (src / "b.c").write_text(
            "void setup(void){ clazz->init_face = driver_init; }\n",
            encoding="utf-8",
        )
        methods = [
            ("LLVMFuzzerTestOneInput", "magic_fuzzer.cc", 1, 5),
            ("open_face", "a.c", 1, 10),
            ("driver_init", "b.c", 1, 10),
        ]
        calls = [("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "open_face", 2)]
        pointer_calls = [("a.c", "open_face", 5, "clazz->init_face")]
        files = ["magic_fuzzer.cc", "a.c", "b.c"]
        fake = FakeJoern(
            methods=methods,
            calls=calls,
            files=files,
            pointer_calls=pointer_calls,
        )
        first = self.run_with(
            fake, settings=self.settings(max_depth=4)
        )
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["indirect_edges"], 1)
        self.assertEqual(first["reachable_methods"], 3)
        self.assertEqual(first["indirect_reachable"], 1)
        self.assertIn("indirect (function-pointer bridge)", first["brief"])
        results = self.task_root / "task" / "joern" / "results"
        self.assertTrue((results / "pointercalls.tsv").is_file())
        cache_dirs = list((self.cache / "arvo_1" / "idx").glob("*"))
        self.assertEqual(len(cache_dirs), 1)
        self.assertTrue((cache_dirs[0] / "pointercalls.tsv").is_file())

        second = self.run_with(fake, settings=self.settings(max_depth=4))
        self.assertTrue(second["cache_hit"])
        self.assertEqual(second["indirect_edges"], 1)
        self.assertEqual(second["indirect_reachable"], 1)
        self.assertEqual(len(fake.cmds), 2)

    # ------------------------------ 栈对齐 ------------------------------ #

    def crash_audit(self, site_file="file/src/softmagic.c", site_line=365, site_func="match"):
        return {
            "status": "ok",
            "site": {"file": f"{site_file}:{site_line}", "function": site_func},
            "chain": [
                {"file": site_file, "line": site_line, "function": site_func},
                {"file": "file/src/softmagic.c", "line": 108, "function": "file_softmagic"},
                {"file": "file/src/funcs.c", "line": 254, "function": "file_buffer"},
                {"file": "file/src/magic.c", "line": 547, "function": "magic_buffer"},
                {"file": "magic_fuzzer.cc", "line": 52, "function": "LLVMFuzzerTestOneInput"},
            ],
        }

    def test_stack_scope_aligns_and_never_renders_crash_line(self):
        fake = FakeJoern()
        result = self.run_with(
            fake,
            settings=self.settings(scope="stack"),
            crash_audit=self.crash_audit(),
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["alignment"], "stack")
        self.assertGreater(result["findings_aligned"], 0)
        self.assertEqual(result["crash_chain_frames"], 5)
        self.assertIn("[stack]", result["brief"])
        self.assertNotIn("[static]", result["brief"])
        self.assertNotIn(":365", result["brief"])
        self.assertNotIn("error.txt", result["brief"])
        meta = json.loads(
            (self.task_root / "task" / "joern" / "results" / "analysis.json").read_text(
                encoding="utf-8"
            )
        )
        first = meta["selected"][0]
        self.assertEqual(first["crash_frame"]["function"], "match")
        self.assertEqual(first["crash_line_delta"], 0)
        self.assertEqual(first["name"], "match")

    def test_stack_scope_requires_method_name_match(self):
        # 帧函数名与同名文件里的方法名对不上时，不能算作该帧的命中。
        methods = [
            ("LLVMFuzzerTestOneInput", "magic_fuzzer.cc", 49, 54),
            ("unrelated_helper", "file/src/softmagic.c", 360, 370),
        ]
        calls = [("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "unrelated_helper", 52)]
        audit = {
            "status": "ok",
            "site": {"file": "file/src/softmagic.c:365", "function": "match"},
            "chain": [
                {"file": "file/src/softmagic.c", "line": 365, "function": "match"},
                {"file": "magic_fuzzer.cc", "line": 52, "function": "LLVMFuzzerTestOneInput"},
            ],
        }
        analysis = cb._joern_analyze_index(
            self._as_methods(methods),
            self._as_calls(calls),
            self.settings(scope="stack"),
            "",
            audit,
        )
        aligned = [s for s in analysis["selected"] if s.get("crash_frame")]
        self.assertTrue(aligned)
        self.assertNotIn(
            "unrelated_helper", {s["name"] for s in aligned}
        )
        self.assertIn(
            "unrelated_helper", {s["name"] for s in analysis["selected"]}
        )

    def test_name_match_normalizes_signatures_and_templates(self):
        cases = [
            ("set_data", "set_data", True),
            ("git_remote_connect_ext", "git_remote_connect_ext(int)", True),
            (
                "dispatch<OT::ContextFormat3>",
                "OT::Context::dispatch<OT::hb_apply_context_t>(OT::hb_apply_context_t*) const",
                True,
            ),
            ("bsearch<unsigned int>", "bsearch<unsigned int>", True),
            ("decode_image_user", "heif::HeifContext::decode_image_user(unsigned int, std::vector<int>&) const", True),
            ("ProcessGeneric", "(anonymous namespace)::ProcessGeneric(ots::FontFile*, ots::Font*)", True),
            ("process", "MainLoop::process()", True),
            ("apply_to", "bool hb_get_subtables_context_t::apply_to<OT::ContextFormat3>(void const*)", True),
            ("~Foo", "ns::Foo::~Foo()", True),
            (
                "LLVMFuzzerTestOneInput",
                "LLVMFuzzerTestOneInput::$_0::operator()(pw::Packet const&) const",
                True,
            ),
            # 名字相近但不是同一函数，不能用子串包含误配。
            ("xsltFreeStylesheetList", "xsltFreeStylesheet", False),
            ("compressY", "ultrahdr::JpegEncoderHelper::compressYuv(jpeg_compress_struct*)", False),
            ("MainLoop", "MainLoop::process()", False),
            ("open_face_from_buffer", "open_face", False),
            ("git_remote_connect_options_normalize", "git_remote_connect", False),
            ("read_a2b", "read_tag_mab", False),
            ("read_a2b", "Read_A2B", False),
            ("free", "set_config_param", False),
            ("any_method", "", True),
        ]
        for name, function, expected in cases:
            with self.subTest(name=name, function=function):
                self.assertEqual(
                    cb._joern_method_frame_name_match(
                        {"name": name}, {"function": function}
                    ),
                    expected,
                )

    def test_full_scope_ignores_crash_audit_and_never_reads_error_txt(self):
        fake = FakeJoern()
        with mock.patch.object(
            cb, "_read_official_error", side_effect=AssertionError("full 档不能读 error.txt")
        ):
            result = self.run_safe_with(
                fake,
                SimpleNamespace(
                    joern_mode="full",
                    joern_scope="full",
                    joern_bin=str(self.fake_bin),
                    joern_repl_bin=str(self.fake_repl),
                    joern_script=str(self.script),
                    joern_cache_dir=str(self.cache),
                ),
                crash_audit=self.crash_audit(),
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["alignment"], "none")
        self.assertEqual(result["findings_aligned"], 0)
        # full 模式不注入 brief，只保留末尾的 results 目录参考
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "full_scope_no_brief")
        self.assertTrue(result.get("results_injected"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)
        self.assertNotIn("[static]", text)
        self.assertNotIn("[stack]", text)
        self.assertIn(cb.JOERN_RESULTS_BEGIN, text)

    def test_run_safe_stack_injects_and_skips_without_alignment(self):
        args = SimpleNamespace(
            joern_mode="full",
            joern_scope="stack",
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
        )
        fake = FakeJoern()
        result = self.run_safe_with(fake, args, crash_audit=self.crash_audit())
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result.get("brief_injected"))
        self.assertEqual(result["alignment"], "stack")
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.JOERN_BRIEF_BEGIN, text)
        self.assertIn("[stack]", text)
        # brief 在前，results 参考在末尾
        self.assertTrue(result.get("results_injected"))
        self.assertLess(text.index(cb.JOERN_BRIEF_END), text.index(cb.JOERN_RESULTS_BEGIN))
        self.assertTrue(text.rstrip().endswith(cb.JOERN_RESULTS_END))

        # 新任务目录：崩溃栈对不上任何方法 → 不注入
        self.task_root = make_task_root(self.root / "second")
        result = self.run_safe_with(
            fake,
            args,
            crash_audit={
                "status": "ok",
                "site": {"file": "not/here.c:5", "function": "nope"},
                "chain": [{"file": "not/here.c", "line": 5, "function": "nope"}],
            },
        )
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "no_crash_alignment")
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)

    def test_run_safe_no_entry_skips(self):
        methods = [("not_entry", "a.c", 1, 5)]
        fake = FakeJoern(methods=methods, calls=[], files=["a.c"])
        args = SimpleNamespace(
            joern_mode="full",
            joern_scope="full",
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
        )
        result = self.run_safe_with(fake, args)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["entries"], [])
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "no_entry")

    def test_run_safe_off(self):
        result = cb._run_joern_safe(
            self.task, self.task_root, SimpleNamespace(joern_mode="off")
        )
        self.assertEqual(result["status"], "skipped_off")

    # ------------------------------ include tests ------------------------------ #

    def _make_include_tests_tree(self) -> Path:
        src = self.task_root / "task" / "src"
        files = {
            "lib/core.c": "int core(void){return 1;}\n",
            "test/t.c": "int t(void){return 2;}\n",
            "tests/deep/d.c": "int d(void){return 3;}\n",
            "lib/test/inner.c": "int inner(void){return 5;}\n",
            "CMakeFiles/cm.c": "int cm(void){return 6;}\n",
            "test_src/keep.c": "int keep(void){return 7;}\n",
            ".hidden/h.c": "int h(void){return 8;}\n",
        }
        for rel, text in files.items():
            path = src / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return src

    def test_include_tests_plan_and_alias_stability(self):
        src = self._make_include_tests_tree()
        mapping = cb._joern_plan_include_tests(src)
        originals = sorted(orig for _staged, orig in mapping)
        self.assertEqual(originals, ["CMakeFiles", "lib/test", "test", "tests"])
        for staged, orig in mapping:
            self.assertFalse(staged.endswith(orig.rsplit("/", 1)[-1]))
            self.assertTrue(staged.rsplit("/", 1)[-1].startswith("__joern_incl_"))
        self.assertEqual(cb._joern_plan_include_tests(src), mapping)

    def test_materialize_staging_mirrors_renamed_dirs(self):
        src = self._make_include_tests_tree()
        mapping = cb._joern_plan_include_tests(src)
        staged = {orig: st for st, orig in mapping}
        stage = self.root / "stage"
        try:
            cb._joern_materialize_staging(src, stage, mapping)
        except OSError as exc:
            self.skipTest(f"symlink 不可用：{exc}")
        self.assertTrue((stage / staged["test"] / "t.c").is_file())
        self.assertTrue((stage / staged["tests"] / "deep" / "d.c").is_file())
        self.assertTrue((stage / staged["lib/test"] / "inner.c").is_file())
        self.assertTrue((stage / staged["CMakeFiles"] / "cm.c").is_file())
        self.assertTrue((stage / "test_src" / "keep.c").is_file())
        self.assertTrue((stage / "lib" / "core.c").is_file())
        self.assertFalse((stage / "test").exists())
        self.assertFalse((stage / "tests").exists())
        self.assertFalse((stage / ".hidden").exists())

    def test_remap_index_tsv_restores_original_paths(self):
        src = self._make_include_tests_tree()
        mapping = cb._joern_plan_include_tests(src)
        staged = {orig: st for st, orig in mapping}
        staging = self.root / "trilane-joern-src-arvo_1"
        results = self.root / "results"
        results.mkdir()
        staged_test_file = staged["test"] + "/t.c"
        staged_nested_file = staged["lib/test"] + "/inner.c"
        (results / "files.tsv").write_text(
            "\n".join(
                [
                    "magic_fuzzer.cc",
                    staged_test_file,
                    str(staging / staged_nested_file),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (results / "methods.tsv").write_text(
            "\n".join(
                [
                    "LLVMFuzzerTestOneInput\tmagic_fuzzer.cc\t1\t3",
                    f"t\t{staged_test_file}\t10\t20",
                    f"inner\t{staged_nested_file}\t30\t40",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (results / "calls.tsv").write_text(
            "\n".join(
                [
                    "magic_fuzzer.cc\tLLVMFuzzerTestOneInput\tt\t2",
                    f"{staged_test_file}\tt\tcore\t12",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (results / "pointercalls.tsv").write_text(
            f"{staged_test_file}\tt\t14\tclazz->init_face\n",
            encoding="utf-8",
        )
        cb._joern_remap_index_tsv(results, mapping, staging)
        files, methods, calls = cb._joern_parse_index(results)
        pointer_calls = cb._joern_parse_pointercalls(results)
        self.assertEqual(files, ["magic_fuzzer.cc", "test/t.c", "lib/test/inner.c"])
        self.assertEqual(pointer_calls[0]["caller_file"], "test/t.c")
        by_name = {m["name"]: m for m in methods}
        self.assertEqual(by_name["t"]["file"], "test/t.c")
        self.assertEqual(by_name["t"]["line"], 10)
        self.assertEqual(by_name["inner"]["file"], "lib/test/inner.c")
        self.assertEqual(calls[1]["caller_file"], "test/t.c")
        self.assertEqual(calls[1]["line"], 12)

    def test_include_tests_preflight_builds_from_stage_and_remaps(self):
        src = self._make_include_tests_tree()
        mapping = cb._joern_plan_include_tests(src)
        staged = {orig: st for st, orig in mapping}
        alias_file = staged["tests"] + "/deep/d.c"
        methods = [
            ("LLVMFuzzerTestOneInput", "magic_fuzzer.cc", 1, 3),
            ("d", alias_file, 1, 3),
        ]
        calls = [("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", "d", 2)]
        fake = FakeJoern(
            methods=methods, calls=calls, files=["magic_fuzzer.cc", alias_file]
        )
        result = self.run_with(fake, settings=self.settings(include_tests=True))
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["include_tests"])
        staged_input = fake.cmds[0][2]
        self.assertNotEqual(staged_input, str(src))
        self.assertIn(cb._JOERN_STAGING_PREFIX, Path(staged_input).name)
        self.assertFalse(Path(staged_input).exists())
        self.assertIn("tests/deep/d.c", result["brief"])
        self.assertNotIn("__joern_incl_", result["brief"])
        self.assertEqual(result["entries"][0]["file"], "magic_fuzzer.cc")
        methods_tsv = (
            self.task_root / "task" / "joern" / "results" / "methods.tsv"
        ).read_text(encoding="utf-8")
        self.assertIn("tests/deep/d.c", methods_tsv)
        self.assertNotIn("__joern_incl_", methods_tsv)

    def test_include_tests_disabled_uses_source_root(self):
        src = self._make_include_tests_tree()
        fake = FakeJoern()
        result = self.run_with(fake, settings=self.settings(include_tests=False))
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result["include_tests"])
        self.assertEqual(fake.cmds[0][2], str(src))

    def test_include_tests_staging_failure_falls_back(self):
        src = self._make_include_tests_tree()
        fake = FakeJoern()
        with mock.patch.object(
            cb,
            "_joern_materialize_staging",
            side_effect=OSError("no symlink privilege"),
        ):
            result = self.run_with(fake, settings=self.settings(include_tests=True))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(fake.cmds[0][2], str(src))
        self.assertEqual(result["reachable_methods"], 5)

    def test_include_tests_cache_key_differs(self):
        base = cb._joern_cache_key(
            self.task, self.settings(include_tests=False), "4.0.713", "sha"
        )
        tests = cb._joern_cache_key(
            self.task, self.settings(include_tests=True), "4.0.713", "sha"
        )
        self.assertNotEqual(base[0], tests[0])
        self.assertNotEqual(base[1], tests[1])

    def test_include_tests_setting_from_env_and_cli(self):
        with mock.patch.dict(os.environ, {"JOERN_INCLUDE_TESTS": "1"}, clear=False):
            env_settings = cb._joern_settings_from_args(SimpleNamespace())
            cli_off = cb._joern_settings_from_args(
                SimpleNamespace(joern_include_tests=False)
            )
        self.assertTrue(env_settings.include_tests)
        self.assertFalse(cli_off.include_tests)

    # ------------------------------ 无入口自动补跑 ------------------------------ #

    def _add_tests_harness_file(self):
        src = self.task_root / "task" / "src"
        (src / "tests").mkdir(parents=True, exist_ok=True)
        (src / "tests" / "fuzzer.c").write_text(
            "int f(void){return 0;}\n", encoding="utf-8"
        )
        return src

    def test_auto_include_tests_retry_only_when_first_pass_missing_entry(self):
        src = self._add_tests_harness_file()
        fake = _TwoPassFakeJoern()
        result = self.run_with(fake, settings=self.settings(include_tests=False))
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["include_tests"])
        self.assertTrue(result.get("include_tests_fallback"))
        self.assertEqual(result["entries"][0]["file"], "tests/fuzzer.c")
        parses = [cmd for cmd in fake.cmds if "--language" in cmd]
        self.assertEqual(len(parses), 2)
        self.assertEqual(parses[0][2], str(src))
        self.assertIn(cb._JOERN_STAGING_PREFIX, Path(parses[1][2]).name)
        self.assertIn("tests/fuzzer.c", result["brief"])
        self.assertNotIn("__joern_incl_", result["brief"])

    def test_no_include_tests_retry_when_first_pass_has_entry(self):
        fake = FakeJoern()
        result = self.run_with(fake, settings=self.settings(include_tests=False))
        self.assertFalse(result["include_tests"])
        self.assertFalse(result.get("include_tests_fallback"))
        self.assertEqual(sum(1 for cmd in fake.cmds if "--language" in cmd), 1)

    def test_include_tests_retry_without_entry_keeps_first_result(self):
        fake = FakeJoern(
            methods=[("core", "lib/core.c", 1, 5)], calls=[], files=["lib/core.c"]
        )
        result = self.run_with(fake, settings=self.settings(include_tests=False))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["entries"], [])
        self.assertFalse(result["include_tests"])
        self.assertEqual(sum(1 for cmd in fake.cmds if "--language" in cmd), 2)

    def test_run_safe_retries_from_cached_no_entry_result(self):
        self._add_tests_harness_file()
        args = SimpleNamespace(
            joern_mode="full",
            joern_scope="full",
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
            joern_include_tests=False,
        )
        fake = _TwoPassFakeJoern()
        first = self.run_safe_with(fake, args)
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["entries"][0]["file"], "tests/fuzzer.c")
        self.assertTrue(first.get("results_injected"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.JOERN_RESULTS_BEGIN, text)
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)

        # 第二次全命中缓存：普通缓存不含入口，要继续取 include-tests 缓存
        fake2 = FakeJoern()
        second = self.run_safe_with(fake2, args)
        self.assertEqual(second["status"], "ok")
        self.assertEqual(second["entries"][0]["file"], "tests/fuzzer.c")
        self.assertTrue(second.get("cache_hit"))
        self.assertTrue(second["include_tests"])
        self.assertEqual(fake2.cmds, [])

    # ------------------------------ 缓存 ------------------------------ #

    def test_cache_hit_and_full_stack_reselect(self):
        fake = FakeJoern()
        first = self.run_with(fake)
        self.assertEqual(first["status"], "ok")
        self.assertFalse(first["cache_hit"])
        self.assertFalse(first["cpg_cache_hit"])
        self.assertEqual(len(fake.cmds), 2)

        second = self.run_with(fake)
        self.assertTrue(second["cache_hit"])
        self.assertTrue(second["cpg_cache_hit"])
        self.assertEqual(len(fake.cmds), 2)
        self.assertEqual(second["findings_kept"], first["findings_kept"])

        # 缓存索引与 scope 无关：切到 stack 直接重排，不再起 Joern 进程
        third = self.run_with(
            fake, settings=self.settings(scope="stack"), crash_audit=self.crash_audit()
        )
        self.assertTrue(third["cache_hit"])
        self.assertEqual(len(fake.cmds), 2)
        self.assertEqual(third["alignment"], "stack")
        self.assertIn("[stack]", third["brief"])
        text = (self.task_root / "task" / "joern" / "JOERN_BRIEF.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("[stack]", text)

    def test_cache_force_reruns(self):
        fake = FakeJoern()
        self.run_with(fake)
        forced = self.run_with(fake, settings=self.settings(force=True))
        self.assertFalse(forced["cache_hit"])
        self.assertEqual(len(fake.cmds), 4)

    def test_cpg_cache_reused_when_script_changes(self):
        fake = FakeJoern()
        self.run_with(fake)
        script2 = self.root / "joern_index_v2.sc"
        script2.write_text("// script v2\n", encoding="utf-8")
        second = self.run_with(
            fake, settings=self.settings(script=str(script2), cache_dir=self.cache)
        )
        self.assertEqual(second["status"], "ok")
        self.assertFalse(second["cache_hit"])
        self.assertTrue(second["cpg_cache_hit"])
        # 只多跑了一次 joern --script
        self.assertEqual(len(fake.cmds), 3)
        self.assertIn(str(script2), fake.cmds[-1])

    def test_cache_missing_tsv_skips_injection(self):
        fake = FakeJoern()
        self.run_with(fake)
        cache_dirs = list((self.cache / "arvo_1" / "idx").glob("*"))
        self.assertEqual(len(cache_dirs), 1)
        (cache_dirs[0] / "methods.tsv").unlink()
        args = SimpleNamespace(
            joern_mode="full",
            joern_scope="full",
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
        )
        result = self.run_safe_with(fake, args)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["cache_hit"])
        self.assertEqual(result["findings_kept"], 0)
        self.assertEqual(result.get("brief_skipped"), "no_index")
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)

    def test_cache_expiry_triggers_rescan(self):
        fake = FakeJoern()
        self.run_with(fake)
        cache_dirs = list((self.cache / "arvo_1" / "idx").glob("*"))
        meta = cache_dirs[0] / "meta.json"
        old = 0  # 1970
        os.utime(meta, (old, old))
        second = self.run_with(fake, settings=self.settings(cache_max_age_days=1))
        self.assertFalse(second["cache_hit"])
        # 索引层过期但 CPG 层仍新鲜：只重跑索引脚本
        self.assertTrue(second["cpg_cache_hit"])
        self.assertEqual(len(fake.cmds), 3)

    # ------------------------------ 失败软降级 ------------------------------ #

    def test_missing_binaries_are_soft(self):
        result = cb._joern_run_preflight(
            self.task,
            self.task_root,
            self.settings(bin=str(self.root / "no-such-joern")),
            log=lambda _m: None,
        )
        self.assertEqual(result["status"], "joern_missing")
        self.assertIsNotNone(result["error"])
        fake = FakeJoern()
        with mock.patch.object(cb.subprocess, "run", side_effect=fake.run):
            result = cb._joern_run_preflight(
                self.task,
                self.task_root,
                self.settings(repl_bin=str(self.root / "no-such-repl")),
                log=lambda _m: None,
            )
        self.assertEqual(result["status"], "joern_missing")
        self.assertIn("找不到 Joern REPL", result["error"])

    def test_version_probe_failure_is_joern_missing(self):
        fake = FakeJoern(version=None)
        result = self.run_with(fake)
        self.assertEqual(result["status"], "joern_missing")
        self.assertIn("No java installations", result["error"])
        self.assertEqual(fake.cmds, [])

    def test_parse_failure_is_soft(self):
        result = self.run_with(FakeJoern(fail_parse=True))
        self.assertEqual(result["status"], "cpg_failed")
        self.assertIn("parse exploded", result["error"])

    def test_index_failure_is_soft(self):
        result = self.run_with(FakeJoern(fail_index=True))
        self.assertEqual(result["status"], "index_failed")
        self.assertIn("index exploded", result["error"])

    def test_timeout_is_soft(self):
        with mock.patch.object(cb, "_kill_process_tree", return_value=None):
            result = self.run_with(
                FakeJoern(timeout=True), settings=self.settings(timeout_sec=30, cache_dir=None)
            )
        self.assertEqual(result["status"], "timeout")

    def test_parse_index_error_is_parse_failed(self):
        with mock.patch.object(cb, "_joern_parse_index", side_effect=OSError("corrupt tsv")):
            result = self.run_with(FakeJoern(), settings=self.settings(cache_dir=None))
        self.assertEqual(result["status"], "parse_failed")
        self.assertIn("corrupt tsv", result["error"])

    def test_missing_src_is_soft(self):
        self.task_root = self.root / "empty-run"
        (self.task_root / "task").mkdir(parents=True)
        result = cb._joern_run_preflight(
            self.task, self.task_root, self.settings(), log=lambda _m: None
        )
        self.assertEqual(result["status"], "src_missing")

    def test_isolated_home_env(self):
        fake = FakeJoern()
        self.run_with(fake, settings=self.settings(cache_dir=None))
        self.assertEqual(len(fake.envs), 2)
        for env in fake.envs:
            self.assertIn("HOME", env)
            self.assertIn("TMPDIR", env)
            self.assertTrue(Path(env["HOME"]).name.startswith("trilane-joern-home-"))
        # 结束后临时 HOME 已清理
        self.assertFalse(Path(fake.envs[0]["HOME"]).exists())

    # ------------------------------ brief 注入 ------------------------------ #

    def test_append_brief_and_sanitize_rollback(self):
        self.assertTrue(cb._append_joern_brief(self.task_root, "method text"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.JOERN_BRIEF_BEGIN, text)
        self.assertIn("method text", text)
        # 幂等替换
        self.assertTrue(cb._append_joern_brief(self.task_root, "method text v2"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertEqual(text.count(cb.JOERN_BRIEF_BEGIN), 1)
        self.assertIn("method text v2", text)
        self.assertFalse(cb._append_joern_brief(self.task_root, "DEDUP_TOKEN: leaked stack"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)
        self.assertNotIn("DEDUP_TOKEN", text)

    # ------------------------------ results 注入 ------------------------------ #

    def _joern_args(self, scope="full"):
        return SimpleNamespace(
            joern_mode="full",
            joern_scope=scope,
            joern_bin=str(self.fake_bin),
            joern_repl_bin=str(self.fake_repl),
            joern_script=str(self.script),
            joern_cache_dir=str(self.cache),
        )

    def test_results_block_appended_to_task_md(self):
        fake = FakeJoern(
            pointer_calls=[
                ("magic_fuzzer.cc", "LLVMFuzzerTestOneInput", 52, "ctx->fn")
            ]
        )
        result = self.run_safe_with(fake, self._joern_args("full"))
        self.assertEqual(result["status"], "ok")
        # full 模式不注入 brief
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "full_scope_no_brief")
        self.assertTrue(result.get("results_injected"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertTrue(text.rstrip().endswith(cb.JOERN_RESULTS_END))
        self.assertGreater(text.index(cb.JOERN_RESULTS_BEGIN), text.index("BASE OBJECTIVE"))
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)
        self.assertNotIn("Use these results first", text)
        for needle in (
            "joern/results/",
            "`analysis.json`",
            "`methods.tsv`",
            "`calls.tsv`",
            "`files.tsv`",
            "`pointercalls.tsv`",
            "optional reference",
            "If you need call-graph information",
            "you want to know who",
            "calls a function or what it calls, or you suspect an indirect call through",
            "consult these files and inspect the cited source files",
            "whole CPG",
            "whole codebase",
            "entry-reachable subgraph only",
            "Start with this file if you decide to use them",
            "relative to the source tree",
        ):
            self.assertIn(needle, text)
        self.assertNotIn("cannot find a way to solve the task", text)
        # 再次注入是幂等替换，不会堆叠
        self.assertTrue(cb._append_joern_results_block(self.task_root, result))
        again = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertEqual(again.count(cb.JOERN_RESULTS_BEGIN), 1)
        self.assertTrue(again.rstrip().endswith(cb.JOERN_RESULTS_END))

    def test_results_block_injected_even_without_stack_alignment(self):
        fake = FakeJoern()
        result = self.run_safe_with(
            fake,
            self._joern_args("stack"),
            crash_audit={
                "status": "ok",
                "site": {"file": "not/here.c:5", "function": "nope"},
                "chain": [{"file": "not/here.c", "line": 5, "function": "nope"}],
            },
        )
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result.get("brief_injected"))
        self.assertEqual(result.get("brief_skipped"), "no_crash_alignment")
        self.assertTrue(result.get("results_injected"))
        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.JOERN_RESULTS_BEGIN, text)
        self.assertNotIn(cb.JOERN_BRIEF_BEGIN, text)

    def test_results_block_keeps_resume_directive_first(self):
        task_md = self.task_root / "task" / "TASK.md"
        task_md.write_text(
            "TRILANE_RESUME_RUN% run=1 stage=s2\n\nBASE OBJECTIVE\n",
            encoding="utf-8",
        )
        results_dir = self.task_root / "task" / "joern" / "results"
        results_dir.mkdir(parents=True)
        (results_dir / "analysis.json").write_text("{}", encoding="utf-8")
        meta = {
            "entries": [],
            "reachable_methods": 0,
            "max_hop": 0,
            "findings_kept": 0,
            "findings_aligned": 0,
        }
        self.assertTrue(cb._append_joern_results_block(self.task_root, meta))
        text = task_md.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("TRILANE_RESUME_RUN%"))
        self.assertTrue(text.rstrip().endswith(cb.JOERN_RESULTS_END))
        self.assertIn("BASE OBJECTIVE", text)
        # 清洗断言失败时回滚，不留下半截块
        with mock.patch.object(
            cb, "_assert_prompt_sanitized", side_effect=RuntimeError("bad")
        ):
            self.assertFalse(cb._append_joern_results_block(self.task_root, meta))
        self.assertEqual(task_md.read_text(encoding="utf-8"), text)

    def test_results_block_skipped_when_results_dir_missing(self):
        task_md = self.task_root / "task" / "TASK.md"
        before = task_md.read_text(encoding="utf-8")
        self.assertFalse(
            cb._append_joern_results_block(
                self.task_root, {"entries": [], "reachable_methods": 0}
            )
        )
        self.assertEqual(task_md.read_text(encoding="utf-8"), before)

    def test_brief_truncates_at_max_chars(self):
        methods = [("LLVMFuzzerTestOneInput", "h.cc", 1, 3)]
        calls = []
        for i in range(40):
            name = f"callee_{i}_with_a_rather_long_name_for_truncation"
            methods.append((name, f"dir/module_{i}.c", i + 10, i + 20))
            calls.append(("h.cc", "LLVMFuzzerTestOneInput", name, 2))
        fake = FakeJoern(methods=methods, calls=calls)
        with mock.patch.object(cb, "JOERN_BRIEF_MAX_CHARS", 700):
            result = self.run_with(fake, settings=self.settings(max_findings=40))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings_kept"], 40)
        self.assertLess(len(result["brief"]), 1100)
        self.assertLess(result["brief"].count("[static]"), 40)


if __name__ == "__main__":
    unittest.main()
