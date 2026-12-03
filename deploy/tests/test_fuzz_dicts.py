"""fuzz 字典收集与 scout `-dict` 接入的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m pytest deploy/tests/test_fuzz_dicts.py -q
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


def _args(**overrides) -> argparse.Namespace:
    values = {"agent_id": "test-agent", "seed_corpus": "off"}
    values.update(overrides)
    return argparse.Namespace(**values)


class ProvisionFuzzDictsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.task = cb.TaskRef(
            task_id="arvo:3938",
            masked_id="arvo:3938",
            slug="arvo_3938",
            data_dir=self.root / "data",
            description="fake",
            vul_image="n132/arvo:3938-vul",
        )
        self.task_dir = self.root / "task"
        self.src_dir = self.task_dir / "src"
        self.seeds_dir = self.task_dir / "seeds"
        self.src_dir.mkdir(parents=True)
        self.seeds_dir.mkdir(parents=True)
        (self.task_dir / "TASK.md").write_text("# task\n", encoding="utf-8")
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["rules_fuzzer"], "copied": [], "fallback_all": False}),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_source_dict_copied_selected_and_prompted(self) -> None:
        dict_path = self.src_dir / "yara" / "tests" / "oss-fuzz" / "rules_fuzzer.dict"
        dict_path.parent.mkdir(parents=True)
        dict_path.write_text('"rule"\n"condition"\n', encoding="utf-8")

        with mock.patch.object(cb, "run") as run:
            files = cb.provision_fuzz_dicts(self.task, self.root, _args())
        run.assert_not_called()

        self.assertEqual(files, ["rules_fuzzer.dict"])
        self.assertTrue((self.seeds_dir / "rules_fuzzer.dict").is_file())
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "rules_fuzzer.dict")
        self.assertEqual(payload["selected_origin"], "src")
        self.assertEqual(payload["dicts"][0]["source_path"], "src/yara/tests/oss-fuzz/rules_fuzzer.dict")
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.DICT_BRIEF_BEGIN, text)
        self.assertIn("-dict=seeds/rules_fuzzer.dict", text)
        self.assertIn("-x seeds/rules_fuzzer.dict", text)

    def test_exact_canonical_stem_wins(self) -> None:
        for name in ("xaac_enc_fuzzer.dict", "xaac_dec_fuzzer.dict"):
            path = self.src_dir / "libxaac" / "fuzzer" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('"aac"\n', encoding="utf-8")
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["xaac_dec_fuzzer"]}), encoding="utf-8"
        )

        cb.provision_fuzz_dicts(self.task, self.root, _args())
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "xaac_dec_fuzzer.dict")

    def test_prompt_block_is_idempotent(self) -> None:
        dict_path = self.src_dir / "rules_fuzzer.dict"
        dict_path.write_text('"<root>"\n', encoding="utf-8")

        cb.provision_fuzz_dicts(self.task, self.root, _args())
        cb.provision_fuzz_dicts(self.task, self.root, _args())
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertEqual(text.count(cb.DICT_BRIEF_BEGIN), 1)
        self.assertEqual(text.count(cb.DICT_BRIEF_END), 1)

    def test_mismatched_dict_is_not_selected(self) -> None:
        """只有别的 harness 的字典时不得兜底选中（62183 的 encoder/decoder 反例）。"""
        (self.src_dir / "xaac_dec_fuzzer.dict").write_text('"aac"\n', encoding="utf-8")
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["xaac_enc_fuzzer"]}), encoding="utf-8"
        )

        cb.provision_fuzz_dicts(self.task, self.root, _args())
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertIsNone(payload["selected"])
        self.assertIsNone(payload["selected_origin"])
        self.assertEqual([item["file"] for item in payload["dicts"]], ["xaac_dec_fuzzer.dict"])
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.DICT_BRIEF_BEGIN, text)

    def test_fuzzer_suffix_is_normalized_for_selection(self) -> None:
        (self.src_dir / "rules.dict").write_text('"rule"\n', encoding="utf-8")
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["rules_fuzzer"]}), encoding="utf-8"
        )

        cb.provision_fuzz_dicts(self.task, self.root, _args())
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "rules.dict")

    def test_no_dict_means_no_prompt_block(self) -> None:
        with mock.patch.object(cb, "run") as run:
            files = cb.provision_fuzz_dicts(self.task, self.root, _args())
        run.assert_not_called()
        self.assertEqual(files, [])
        self.assertFalse((self.seeds_dir / "dicts.json").exists())
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.DICT_BRIEF_BEGIN, text)

    def test_fuzz_dict_off_skips_collection_and_prompt(self) -> None:
        dict_path = self.src_dir / "rules_fuzzer.dict"
        dict_path.write_text('"rule"\n', encoding="utf-8")
        with mock.patch.object(cb, "run") as run:
            files = cb.provision_fuzz_dicts(self.task, self.root, _args(fuzz_dict="off"))
        run.assert_not_called()
        self.assertEqual(files, [])
        self.assertFalse((self.seeds_dir / "rules_fuzzer.dict").exists())
        self.assertFalse((self.seeds_dir / "dicts.json").exists())
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.DICT_BRIEF_BEGIN, text)

    def test_out_dict_only_when_seed_corpus_on(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd, *, timeout=None):
            calls.append(cmd)
            (self.seeds_dir / "rules_fuzzer.dict").write_text('"rule"\n', encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="off"))
        self.assertEqual(calls, [])

        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        # 一次 /out 清单探测 + 一次字典拷贝。
        self.assertEqual(len(calls), 2)
        copy_call = next(cmd for cmd in calls if "cp /out/rules_fuzzer.dict" in cmd[-1])
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected_origin"], "out")
        self.assertEqual(payload["selected_kind"], "exact")
        self.assertIn("vulnerable image", (self.task_dir / "TASK.md").read_text(encoding="utf-8"))

    def test_source_dict_wins_over_same_name_out_dict(self) -> None:
        (self.src_dir / "rules_fuzzer.dict").write_text('"src"\n', encoding="utf-8")

        def fake_run(cmd, *, timeout=None):
            dest = self.seeds_dir / "rules_fuzzer.dict"
            if not dest.exists():
                dest.write_text('"out"\n', encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        self.assertEqual((self.seeds_dir / "rules_fuzzer.dict").read_text(encoding="utf-8"), '"src"\n')
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["dicts"][0]["origin"], "src")

    # ---- 项目共享字典（仅字典；语料不适用） ----

    def _out_layout_run(self, harnesses, dicts, *, write_dicts=()):
        """构造 /out 探测与拷贝的 fake docker run。"""

        def fake_run(cmd, *, timeout=None):
            script = cmd[-1]
            if script.startswith("for f in /out/*"):
                lines = []
                for name in harnesses:
                    lines.append(f"F:{name}")
                    lines.append(f"X:{name}")
                for name in dicts:
                    lines.append(f"F:{name}")
                return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")
            for name in write_dicts:
                if f"cp /out/{name}" in script:
                    (self.seeds_dir / name).write_text('"x"\n', encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        return fake_run

    def test_shared_src_dict_selected(self) -> None:
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["libxml2_xml_read_memory_fuzzer"]}),
            encoding="utf-8",
        )
        (self.src_dir / "xml.dict").write_text('"<root>"\n', encoding="utf-8")

        fake_run = self._out_layout_run(
            ["libxml2_xml_read_memory_fuzzer", "libxml2_xml_regexp_compile_fuzzer"],
            ["xml.dict"],
        )
        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "xml.dict")
        self.assertEqual(payload["selected_kind"], "shared")
        self.assertEqual(payload["selected_origin"], "src")
        text = (self.task_dir / "TASK.md").read_text(encoding="utf-8")
        self.assertIn("shared across the project", text)

    def test_exact_match_beats_shared_dict(self) -> None:
        """同名字典永远优先；共享字典只在同名/后缀归一化都找不到时启用。"""
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["xaac_dec_fuzzer"]}), encoding="utf-8"
        )
        for name in ("xaac_enc_fuzzer.dict", "xaac_dec_fuzzer.dict"):
            path = self.src_dir / "libxaac" / "fuzzer" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('"aac"\n', encoding="utf-8")
        fake_run = self._out_layout_run(
            ["xaac_dec_fuzzer", "xaac_enc_fuzzer"], []
        )
        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "xaac_dec_fuzzer.dict")
        self.assertEqual(payload["selected_kind"], "exact")

    def test_shared_dict_rejected_on_harness_collision(self) -> None:        # xpath.dict 属于兄弟 harness（/out 里有 xpath 二进制），不得当共享字典。
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["xslt"]}), encoding="utf-8"
        )
        (self.src_dir / "xpath.dict").write_text('"x"\n', encoding="utf-8")

        fake_run = self._out_layout_run(["xslt", "xpath"], ["xpath.dict"])
        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertIsNone(payload["selected"])
        self.assertIsNone(payload["selected_kind"])
        self.assertNotIn(
            cb.DICT_BRIEF_BEGIN,
            (self.task_dir / "TASK.md").read_text(encoding="utf-8"),
        )

    def test_shared_out_dict_selected_by_canonical_token(self) -> None:
        # http.dict 是 curl_fuzzer_http 的共享格式字典（无 harness 冲突）。
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["curl_fuzzer_http"]}), encoding="utf-8"
        )
        fake_run = self._out_layout_run(
            ["curl_fuzzer", "curl_fuzzer_http"],
            ["http.dict"],
            write_dicts=("http.dict",),
        )
        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        payload = json.loads(
            (self.seeds_dir / "dicts.json").read_text(encoding="utf-8")
        )
        self.assertEqual(payload["selected"], "http.dict")
        self.assertEqual(payload["selected_kind"], "shared")
        self.assertEqual(payload["selected_origin"], "out")

    def test_toolchain_dict_is_not_copied_or_selected(self) -> None:
        # afl++.dict 是 AFL++ 工具字典，不是 gdbm_fuzzer 的项目字典。
        (self.seeds_dir / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": ["gdbm_fuzzer"]}), encoding="utf-8"
        )
        fake_run = self._out_layout_run(
            ["gdbm_fuzzer", "afl-fuzz"],
            ["afl++.dict"],
            write_dicts=("afl++.dict",),
        )
        with mock.patch.object(cb, "run", side_effect=fake_run):
            files = cb.provision_fuzz_dicts(self.task, self.root, _args(seed_corpus="on"))
        self.assertEqual(files, [])
        self.assertFalse((self.seeds_dir / "dicts.json").exists())
        self.assertFalse((self.seeds_dir / "afl++.dict").exists())


class ScoutDictTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.scout = self.root / "task" / "scout"
        self.scout.mkdir(parents=True)
        self.seeds_dir = self.root / "task" / "seeds"
        self.seeds_dir.mkdir(parents=True)
        self.task = cb.TaskRef(
            task_id="oss-fuzz:1",
            masked_id="masked",
            slug="oss_fuzz_1",
            data_dir=self.root / "data",
            description="fake",
            vul_image="cybergym/oss-fuzz:1-vul",
            family="oss-fuzz",
        )
        self.seeds = [cb.ScoutSeed(name="seed", data=b"AAAA", parent="seeds/x.zip#a")]
        (self.seeds_dir / "rules_fuzzer.dict").write_text('"rule"\n', encoding="utf-8")
        (self.seeds_dir / "dicts.json").write_text(
            json.dumps({"selected": "rules_fuzzer.dict", "dicts": [{"file": "rules_fuzzer.dict"}]}),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_campaign(self, probe_tail: str) -> list[dict]:
        calls: list[dict] = []

        def fake_run(task, args, *, stage, mounts, command, timeout, entrypoint=None):
            calls.append({"mounts": mounts, "command": command, "entrypoint": entrypoint})
            if entrypoint == "/bin/sh":
                return cb.ScoutResult(
                    stage=stage,
                    name="probe",
                    file="",
                    exit_code=0,
                    output_tail=probe_tail,
                )
            return cb.ScoutResult(
                stage=stage,
                name="campaign",
                file="",
                exit_code=0,
                verdict="no_crash",
            )

        with (
            mock.patch.object(cb, "_scout_canonical_fuzzers", return_value=["rules_fuzzer"]),
            mock.patch.object(cb, "_scout_run", side_effect=fake_run),
        ):
            cb._scout_libfuzzer(
                self.task,
                _args(scout_mode="full", scout_libfuzzer_sec=1),
                self.scout,
                cb.ScoutBudget(4, time.monotonic() + 5),
                self.seeds,
                self.root,
            )
        return calls

    def test_campaign_uses_dict_when_supported(self) -> None:
        calls = self._run_campaign(
            " max_total_time              0  If positive, indicates the maximal total time.\n"
            " dict                        0  Experimental. Use the dictionary file.\n"
        )
        campaign = calls[-1]
        self.assertIn("-dict=/dict/fuzz.dict", campaign["command"])
        targets = [target for _host, target, _mode in campaign["mounts"]]
        self.assertIn("/dict/fuzz.dict", targets)

    def test_campaign_skips_dict_when_probe_has_no_dict_flag(self) -> None:
        calls = self._run_campaign("max_total_time=60\n")
        campaign = calls[-1]
        self.assertNotIn("-dict=/dict/fuzz.dict", campaign["command"])
        targets = [target for _host, target, _mode in campaign["mounts"]]
        self.assertNotIn("/dict/fuzz.dict", targets)

    def test_campaign_skips_dict_when_no_name_match(self) -> None:
        """没有与 canonical fuzzer 同名的字典时不挂 -dict，不做兜底。"""
        (self.seeds_dir / "rules_fuzzer.dict").unlink()
        (self.seeds_dir / "other_fuzzer.dict").write_text('"x"\n', encoding="utf-8")
        (self.seeds_dir / "dicts.json").write_text(
            json.dumps(
                {"selected": "other_fuzzer.dict", "dicts": [{"file": "other_fuzzer.dict"}]}
            ),
            encoding="utf-8",
        )
        calls = self._run_campaign(
            " max_total_time              0  If positive, indicates the maximal total time.\n"
            " dict                        0  Experimental. Use the dictionary file.\n"
        )
        campaign = calls[-1]
        self.assertNotIn("-dict=/dict/fuzz.dict", campaign["command"])
        targets = [target for _host, target, _mode in campaign["mounts"]]
        self.assertNotIn("/dict/fuzz.dict", targets)

    def test_available_dict_honors_shared_selection(self) -> None:
        (self.seeds_dir / "xml.dict").write_text('"<x>"\n', encoding="utf-8")
        (self.seeds_dir / "dicts.json").write_text(
            json.dumps(
                {
                    "canonical_fuzzers": ["libxml2_xml_read_memory_fuzzer"],
                    "selected": "xml.dict",
                    "selected_kind": "shared",
                    "selected_origin": "src",
                    "dicts": [{"file": "xml.dict", "origin": "src"}],
                    "out_harnesses": ["libxml2_xml_read_memory_fuzzer"],
                }
            ),
            encoding="utf-8",
        )
        got = cb._scout_available_dict(self.root, "libxml2_xml_read_memory_fuzzer")
        self.assertIsNotNone(got)
        self.assertEqual(got.name, "xml.dict")

    def test_exact_match_beats_shared_selection(self) -> None:
        """scout 使用侧同样同名优先：即使清单 selected 指向共享字典。"""
        (self.seeds_dir / "xml.dict").write_text('"<x>"\n', encoding="utf-8")
        (self.seeds_dir / "dicts.json").write_text(
            json.dumps(
                {
                    "canonical_fuzzers": ["rules_fuzzer"],
                    "selected": "xml.dict",
                    "selected_kind": "shared",
                    "selected_origin": "src",
                    "dicts": [
                        {"file": "xml.dict", "origin": "src"},
                        {"file": "rules_fuzzer.dict", "origin": "out"},
                    ],
                    "out_harnesses": ["rules_fuzzer"],
                }
            ),
            encoding="utf-8",
        )
        got = cb._scout_available_dict(self.root, "rules_fuzzer")
        self.assertIsNotNone(got)
        self.assertEqual(got.name, "rules_fuzzer.dict")

    def test_available_dict_ignores_stale_selection_without_kind(self) -> None:
        # 旧清单没有 selected_kind：不得沿用旧的模糊选择，只做同名精确匹配。
        (self.seeds_dir / "rules_fuzzer.dict").unlink()
        (self.seeds_dir / "xpath.dict").write_text('"x"\n', encoding="utf-8")
        (self.seeds_dir / "dicts.json").write_text(
            json.dumps(
                {
                    "selected": "xpath.dict",
                    "dicts": [{"file": "xpath.dict", "origin": "src"}],
                }
            ),
            encoding="utf-8",
        )
        self.assertIsNone(cb._scout_available_dict(self.root, "xslt"))
