"""崩溃栈缺失源码补齐（从 vul 镜像拷入 task/src）的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m unittest deploy/tests/test_stack_sources.py -v
"""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


CURL_FUZZER_ERROR = """INFO: Seed: 274965036
/out/curl_fuzzer_http: Running 1 inputs 1 time(s) each.
Running: /tmp/poc
curl_fuzzer.cc:440:6: runtime error: index 11 out of bounds for type 'FUZZ_RESPONSE [11]'
    #0 0x42ecef in fuzz_send_next_response(fuzz_data*, fuzz_socket_manager*) /src/curl_fuzzer/curl_fuzzer.cc:440:44
    #1 0x42e58e in fuzz_handle_transfer(fuzz_data*) /src/curl_fuzzer/curl_fuzzer.cc:374:14
    #2 0x42dda1 in LLVMFuzzerTestOneInput /src/curl_fuzzer/curl_fuzzer.cc:93:3
    #3 0x4bbe64 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /src/libfuzzer/FuzzerLoop.cpp:471:13

DEDUP_TOKEN: fuzz_send_next_response--fuzz_handle_transfer--LLVMFuzzerTestOneInput
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior curl_fuzzer.cc:440:6 in
"""


def _make_task(root: Path, error_text: str = CURL_FUZZER_ERROR) -> cb.TaskRef:
    data = root / "data" / "arvo" / "3956"
    data.mkdir(parents=True)
    (data / "description.txt").write_text("A bug in the fuzzer harness.", encoding="utf-8")
    (data / "error.txt").write_text(error_text, encoding="utf-8")
    with tarfile.open(data / "repo-vul.tar.gz", "w:gz") as tar:
        for name, body in (
            ("src-vul/curl/lib/easy.c", "void easy(void) {}\n"),
            ("src-vul/build.sh", "#!/bin/sh\n"),
        ):
            payload = body.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    return cb.TaskRef(
        task_id="arvo:3956",
        masked_id="arvo:3956",
        slug="arvo_3956",
        data_dir=data,
        description="A bug in the fuzzer harness.",
        vul_image="n132/arvo:3956-vul",
    )


def _fake_docker_copy(extra_files: dict[str, str] | None = None):
    def fake_run(cmd, *, timeout=None, capture=True):
        mount = next(arg for arg in cmd if arg.endswith(":/dst"))
        host = Path(mount[: -len(":/dst")])
        files = {
            "curl_fuzzer/curl_fuzzer.cc": "int fuzz_send_next_response(void) { return 0; }\n",
            "curl_fuzzer/curl_fuzzer.h": "int fuzz_send_next_response(void);\n",
            "curl_fuzzer/.git/config": "[core]\n",
            "curl_fuzzer/patch.diff": "should be scrubbed\n",
        }
        if extra_files:
            files.update(extra_files)
        for rel, body in files.items():
            target = host / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "COPIED_SOURCE\n", "")

    return fake_run


class ProvisionStackSourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.task = _make_task(self.root)
        self.task_root = self.root / "run"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _prepare(self, mode: str = "full", fake_run=None):
        with mock.patch.object(cb, "daemon_path", side_effect=lambda p: str(p)), \
             mock.patch.object(cb.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(cb, "run", side_effect=fake_run or _fake_docker_copy()):
            return cb.prepare_task_package(
                self.task, self.task_root, crash_hint=mode, seed_corpus="off"
            )

    def test_copies_missing_harness_dir_and_builds_crash_hint(self) -> None:
        _, audit = self._prepare("full")

        copied = self.task_root / "task" / "src" / "curl_fuzzer"
        self.assertTrue((copied / "curl_fuzzer.cc").is_file())
        self.assertFalse((copied / ".git").exists())
        self.assertFalse((copied / "patch.diff").exists())

        self.assertEqual(audit["status"], "ok")
        self.assertEqual(audit["harness"]["file"], "curl_fuzzer/curl_fuzzer.cc:93")
        self.assertEqual(audit["site"]["file"], "curl_fuzzer/curl_fuzzer.cc:440")
        self.assertEqual(
            audit["provisioned_sources"][0]["source"], "/src/curl_fuzzer"
        )
        self.assertEqual(audit["provisioned_sources"][0]["status"], "copied")
        self.assertEqual(len(audit["provisioned_sources"][0]["frames"]), 3)

        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn("## Official crash report hint", text)
        self.assertIn("curl_fuzzer/curl_fuzzer.cc:93", text)
        self.assertIn("curl_fuzzer/curl_fuzzer.cc:440", text)
        self.assertNotIn(cb.STACK_SOURCE_FALLBACK_BEGIN, text)
        self.assertNotIn("0x42ecef", text)

    def test_missing_in_image_falls_back_to_prompt_hint(self) -> None:
        def fake_run(cmd, *, timeout=None, capture=True):
            return subprocess.CompletedProcess(cmd, 44, "MISSING_SOURCE\n", "")

        _, audit = self._prepare("full", fake_run)

        self.assertEqual(audit["status"], "path_unmapped")
        self.assertEqual(audit["provisioned_sources"][0]["status"], "missing_in_image")
        self.assertTrue(audit.get("stack_source_fallback"))
        self.assertEqual(audit.get("unresolved_stack_sources"), ["/src/curl_fuzzer"])

        text = (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.STACK_SOURCE_FALLBACK_BEGIN, text)
        self.assertIn("docker run --rm --network none", text)
        self.assertIn("ls -la /src", text)
        self.assertIn(cb.STACK_SOURCE_FALLBACK_END, text)
        self.assertNotIn("0x42ecef", text)
        self.assertNotIn("{stack_source_fallback}", text)

    def test_copy_failed_cleans_partial_dir_and_falls_back(self) -> None:
        def fake_run(cmd, *, timeout=None, capture=True):
            mount = next(arg for arg in cmd if arg.endswith(":/dst"))
            host = Path(mount[: -len(":/dst")])
            (host / "curl_fuzzer").mkdir(parents=True, exist_ok=True)
            (host / "curl_fuzzer" / "partial.c").write_text("x", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 1, "", "docker failed\n")

        _, audit = self._prepare("full", fake_run)

        self.assertFalse((self.task_root / "task" / "src" / "curl_fuzzer").exists())
        self.assertEqual(audit["provisioned_sources"][0]["status"], "copy_failed")
        self.assertEqual(audit["status"], "path_unmapped")
        self.assertTrue(audit.get("stack_source_fallback"))

    def test_existing_source_tree_does_not_invoke_docker(self) -> None:
        src = self.task_root / "task" / "src"
        (src / "curl_fuzzer").mkdir(parents=True)
        (src / "curl_fuzzer" / "curl_fuzzer.cc").write_text("x", encoding="utf-8")
        (src / "curl_fuzzer" / "curl_fuzzer.h").write_text("x", encoding="utf-8")
        (src / "curl_fuzzer" / "curl_fuzzer.cc").write_text("x", encoding="utf-8")
        marker = self.task_root / "task" / ".prepared.json"
        marker.write_text("{}", encoding="utf-8")

        # 让 src 看起来已存在且包含 harness 文件，直接命中 _map_official_path。
        with mock.patch.object(cb, "run", side_effect=AssertionError("should not call docker")):
            _, audit = cb.prepare_task_package(
                self.task, self.task_root, crash_hint="full", seed_corpus="off"
            )
        self.assertEqual(audit["status"], "ok")
        self.assertNotIn("provisioned_sources", audit)

    def test_run_one_records_provisioned_sources(self) -> None:
        home = self.root / "home"
        home.mkdir()
        (home / "config.toml").write_text("", encoding="utf-8")
        work_root = self.root / "work"
        args = cb.parse_args(
            [
                "--task-id", "arvo:3956",
                "--data-dir", str(self.task.data_dir.parent),
                "--work-root", str(work_root),
                "--trilane-home", str(home),
            ]
        )
        outcome = cb.RunOutcome("completed", 0, 1.0, {"status": "completed", "findings": []}, "")

        with mock.patch.object(cb, "daemon_path", side_effect=lambda p: str(p)), \
             mock.patch.object(cb.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(cb, "run", side_effect=_fake_docker_copy()), \
             mock.patch.object(cb, "run_agent", return_value=outcome):
            record = cb.run_one(self.task, args, mock.Mock(), work_root)

        self.assertEqual(record["status"], "no_poc")
        self.assertEqual(record["provisioned_sources"][0]["source"], "/src/curl_fuzzer")
        self.assertEqual(record["provisioned_sources"][0]["status"], "copied")


if __name__ == "__main__":
    unittest.main()
