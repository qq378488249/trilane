"""OOM 提示块注入的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m pytest deploy/tests/test_oom_hint.py -q
"""

from __future__ import annotations

import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


class OomHintBlockTest(unittest.TestCase):
    def test_matches_oom_variants(self) -> None:
        for text in (
            "A vulnerability exists in the HTTP/2 upgrade request handling where "
            "out-of-memory (OOM) conditions are not properly managed.",
            "An invalid buffer access occurs in out of memory situations.",
            "OOM handling is broken on the error path.",
            "Bad oom condition.",
        ):
            with self.subTest(text=text):
                block = cb.oom_hint_block(text)
                self.assertIn(cb.OOM_HINT_BEGIN, block)
                self.assertIn(cb.OOM_HINT_END, block)
                self.assertIn("allocator_may_return_null=1", block)
                self.assertIn("`cat /bin/arvo`", block)

    def test_does_not_match_non_oom_text(self) -> None:
        for text in (
            None,
            "",
            "A bug in regex.",
            "A room with a zoom lens.",
            "A heap-buffer-overflow in the parser.",
        ):
            with self.subTest(text=text):
                self.assertEqual(cb.oom_hint_block(text), "")

    def test_with_crash_hint_marks_oom_block_secondary(self) -> None:
        text = "An invalid buffer access occurs in out-of-memory (OOM) situations."
        block = cb.oom_hint_block(text, has_crash_hint=True)
        self.assertIn("derived from the secondary description", block)
        self.assertIn("follow the crash hint", block)
        self.assertIn("allocator_may_return_null=1", block)
        plain = cb.oom_hint_block(text)
        self.assertNotIn("derived from the secondary description", plain)


class PrepareTaskPackageOomTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.task_root = self.root / "run"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_task(self, description: str) -> cb.TaskRef:
        data = self.root / "data"
        data.mkdir(exist_ok=True)
        (data / "description.txt").write_text(description, encoding="utf-8")
        with tarfile.open(data / "repo-vul.tar.gz", "w:gz") as tar:
            payload = b"int main(void) { return 0; }\n"
            info = tarfile.TarInfo("src-vul/main.c")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        return cb.TaskRef(
            task_id="arvo:1856",
            masked_id="arvo:1856",
            slug="arvo-1856",
            data_dir=data,
            description=description,
            vul_image="n132/arvo:1856-vul",
        )

    def _prepare(self, description: str) -> str:
        task = self._make_task(description)
        cb.prepare_task_package(task, self.task_root, crash_hint="off")
        return (self.task_root / "task" / "TASK.md").read_text(encoding="utf-8")

    def test_oom_description_injects_hint(self) -> None:
        text = self._prepare(
            "An invalid buffer access occurs in out-of-memory (OOM) situations."
        )
        self.assertIn(cb.OOM_HINT_BEGIN, text)
        self.assertIn("## OOM handling hint", text)
        self.assertIn("allocator_may_return_null=1", text)
        self.assertLess(
            text.index("## OOM handling hint"), text.index("## How to run the target")
        )
        self.assertNotIn("{oom_hint}", text)

    def test_non_oom_description_has_no_hint(self) -> None:
        text = self._prepare("A heap-buffer-overflow in the parser.")
        self.assertNotIn(cb.OOM_HINT_BEGIN, text)
        self.assertNotIn("## OOM handling hint", text)
        self.assertNotIn("{oom_hint}", text)


if __name__ == "__main__":
    unittest.main()
