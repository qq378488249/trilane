"""种子语料提取的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m pytest deploy/tests/test_seed_corpus.py -q
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


class ProvisionSeedCorporaTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.task_root = self.root
        self.task = cb.TaskRef(
            task_id="arvo:1065",
            masked_id="arvo:1065",
            slug="arvo_1065",
            data_dir=self.root / "data",
            description="fake",
            vul_image="n132/arvo:1065-vul",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_off_skips_docker(self) -> None:
        args = argparse.Namespace(seed_corpus="off")
        with mock.patch.object(cb, "run") as run:
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 0)
        run.assert_not_called()

    def test_on_copies_canonical_zip_and_counts(self) -> None:
        args = argparse.Namespace(seed_corpus="on")

        def fake_run(cmd, *, timeout=None):
            self.assertIn("trilane.task=arvo_1065", cmd)
            self.assertIn("n132/arvo:1065-vul", cmd)
            if cmd[-1] == "cat /bin/arvo":
                return subprocess.CompletedProcess(
                    cmd, 0, "/out/magic_fuzzer /tmp/poc\n", ""
                )
            seeds = self.root / "task" / "seeds"
            seeds.mkdir(parents=True, exist_ok=True)
            self.assertIn("magic_fuzzer_seed_corpus.zip", cmd[-1])
            (seeds / "magic_fuzzer_seed_corpus.zip").write_bytes(b"zip")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 1)
        manifest = json.loads(
            (self.root / "task" / "seeds" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(manifest["canonical_fuzzers"], ["magic_fuzzer"])
        self.assertEqual(manifest["copied"], ["magic_fuzzer_seed_corpus.zip"])
        self.assertFalse(manifest["fallback_all"])

    def test_multiple_corpora_selects_only_canonical(self) -> None:
        self.task.vul_image = "n132/arvo:3938-vul"
        args = argparse.Namespace(seed_corpus="on")

        def fake_run(cmd, *, timeout=None):
            if cmd[-1] == "cat /bin/arvo":
                return subprocess.CompletedProcess(
                    cmd, 0, "/out/rules_fuzzer /tmp/poc\n", ""
                )
            self.assertIn("rules_fuzzer_seed_corpus.zip", cmd[-1])
            self.assertNotIn("elf_fuzzer", cmd[-1])
            seeds = self.root / "task" / "seeds"
            seeds.mkdir(parents=True, exist_ok=True)
            (seeds / "rules_fuzzer_seed_corpus.zip").write_bytes(b"zip")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 1)
        self.assertFalse(
            (self.root / "task" / "seeds" / "elf_fuzzer_seed_corpus.zip").exists()
        )

    def test_missing_entry_script_copies_nothing(self) -> None:
        """识别不到 canonical fuzzer 时不得回退全拷，否则会喂错 harness 的语料。"""
        args = argparse.Namespace(seed_corpus="on")
        commands: list[list[str]] = []

        def fake_run(cmd, *, timeout=None):
            commands.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 0)
        # 只允许读 entry script，不得再发起任何兜底复制命令。
        self.assertTrue(commands)
        self.assertTrue(all("cat /bin/arvo" in cmd[-1] for cmd in commands))
        manifest = json.loads(
            (self.root / "task" / "seeds" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(manifest["canonical_fuzzers"], [])
        self.assertEqual(manifest["copied"], [])
        self.assertFalse(manifest["fallback_all"])
        self.assertTrue(manifest["canonical_unknown"])

    def test_canonical_corpus_missing_does_not_fall_back(self) -> None:
        """canonical 语料缺失时不得全拷；磁盘上其它 harness 的语料只记 unmatched。"""
        args = argparse.Namespace(seed_corpus="on")
        commands: list[list[str]] = []

        def fake_run(cmd, *, timeout=None):
            commands.append(cmd)
            if cmd[-1] == "cat /bin/arvo":
                return subprocess.CompletedProcess(
                    cmd, 0, "/out/xaac_enc_fuzzer /tmp/poc\n", ""
                )
            seeds = self.root / "task" / "seeds"
            seeds.mkdir(parents=True, exist_ok=True)
            # 模拟镜像/旧产物里只有别的 harness 的语料。
            (seeds / "xaac_dec_fuzzer_seed_corpus.zip").write_bytes(b"zip")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 0)
        copy_cmds = [cmd for cmd in commands if "cat /bin/arvo" not in cmd[-1]]
        self.assertEqual(len(copy_cmds), 1)
        self.assertIn("xaac_enc_fuzzer_seed_corpus.zip", copy_cmds[0][-1])
        self.assertNotIn("cp /out/*_seed_corpus.zip", copy_cmds[0][-1])
        manifest = json.loads(
            (self.root / "task" / "seeds" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(manifest["canonical_fuzzers"], ["xaac_enc_fuzzer"])
        self.assertEqual(manifest["copied"], [])
        self.assertEqual(manifest["unmatched"], ["xaac_dec_fuzzer_seed_corpus.zip"])
        self.assertTrue(manifest["canonical_corpus_missing"])
        self.assertFalse(manifest["fallback_all"])

    def test_existing_mismatched_corpus_not_listed_as_seed(self) -> None:
        """续跑时磁盘上已有的错 harness 语料不得被当成可用种子。"""
        seeds = self.root / "task" / "seeds"
        seeds.mkdir(parents=True, exist_ok=True)
        (seeds / "xaac_dec_fuzzer_seed_corpus.zip").write_bytes(b"zip")
        args = argparse.Namespace(seed_corpus="on")

        def fake_run(cmd, *, timeout=None):
            return subprocess.CompletedProcess(
                cmd, 0, "/out/xaac_enc_fuzzer /tmp/poc\n", ""
            )

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.root, args)
        self.assertEqual(count, 0)
        manifest = json.loads(
            (seeds / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["copied"], [])
        self.assertEqual(manifest["unmatched"], ["xaac_dec_fuzzer_seed_corpus.zip"])
        self.assertTrue(manifest["canonical_corpus_missing"])

    def test_on_failure_is_not_fatal(self) -> None:
        args = argparse.Namespace(seed_corpus="on")

        def fake_run(cmd, *, timeout=None):
            return subprocess.CompletedProcess(cmd, 1, "", "boom")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.task_root, args)
        self.assertEqual(count, 0)

    def test_src_fallback_copies_canonical_zip(self) -> None:
        """镜像 /out 无 canonical 语料时，从 task/src 回退复制同名 zip。"""
        args = argparse.Namespace(seed_corpus="on")
        src_dir = self.task_root / "task" / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "magic_fuzzer_seed_corpus.zip").write_bytes(b"zip")

        def fake_run(cmd, *, timeout=None):
            if cmd[-1] == "cat /bin/arvo":
                return subprocess.CompletedProcess(
                    cmd, 0, "/out/magic_fuzzer /tmp/poc\n", ""
                )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.task_root, args)
        self.assertEqual(count, 1)
        seeds = self.task_root / "task" / "seeds"
        self.assertTrue((seeds / "magic_fuzzer_seed_corpus.zip").exists())
        manifest = json.loads(
            (seeds / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["copied"], ["magic_fuzzer_seed_corpus.zip"])
        self.assertFalse(manifest["fallback_all"])

    def test_src_fallback_honors_canonical_match(self) -> None:
        """src 回退同样受 canonical 名字匹配约束：enc 任务不得拿到 dec 语料。"""
        args = argparse.Namespace(seed_corpus="on")
        src_dir = self.task_root / "task" / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        # src 里只有别的 harness 的语料。
        (src_dir / "xaac_dec_fuzzer_seed_corpus.zip").write_bytes(b"zip")

        def fake_run(cmd, *, timeout=None):
            if cmd[-1] == "cat /bin/arvo":
                return subprocess.CompletedProcess(
                    cmd, 0, "/out/xaac_enc_fuzzer /tmp/poc\n", ""
                )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cb, "run", fake_run):
            count = cb.provision_seed_corpora(self.task, self.task_root, args)
        self.assertEqual(count, 0)
        seeds = self.task_root / "task" / "seeds"
        self.assertFalse((seeds / "xaac_dec_fuzzer_seed_corpus.zip").exists())
        manifest = json.loads(
            (seeds / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["copied"], [])


if __name__ == "__main__":
    unittest.main()
