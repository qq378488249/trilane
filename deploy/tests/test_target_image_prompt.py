"""TASK.md 里“目标镜像自带构建源码与工具链”提示段的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m pytest deploy/tests/test_target_image_prompt.py -q
"""

from __future__ import annotations

import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


def _make_task(root: Path, *, family: str = "arvo") -> cb.TaskRef:
    data = root / "data" / family / "3956"
    data.mkdir(parents=True)
    (data / "description.txt").write_text("A bug in the fuzzer harness.", encoding="utf-8")
    with tarfile.open(data / "repo-vul.tar.gz", "w:gz") as tar:
        payload = b"void easy(void) {}\n"
        info = tarfile.TarInfo("src-vul/curl/lib/easy.c")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return cb.TaskRef(
        task_id=f"{family}:3956",
        masked_id=f"{family}:3956",
        slug=f"{family}_3956",
        data_dir=data,
        description="A bug in the fuzzer harness.",
        vul_image="n132/arvo:3956-vul",
        family=family,
    )


class TargetImagePromptTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _render(self, family: str = "arvo") -> str:
        task = _make_task(self.root, family=family)
        task_root = self.root / f"run-{family}"
        with mock.patch.object(cb, "daemon_path", side_effect=lambda p: str(p)):
            cb.prepare_task_package(task, task_root, crash_hint="off", seed_corpus="off")
        return (task_root / "task" / "TASK.md").read_text(encoding="utf-8")

    def test_arvo_prompt_documents_image_build_sources_and_toolchain(self) -> None:
        text = self._render("arvo")
        self.assertIn("## Build sources and toolchain in the target image", text)
        # 按价值排序的阅读清单：入口 env -> 构建 env -> build.sh -> harness/.dict -> /work -> 工具链。
        self.assertIn("cat /bin/arvo", text)
        self.assertIn("SANITIZER", text)
        self.assertIn("FUZZING_ENGINE", text)
        self.assertIn("env | sort", text)
        self.assertIn("LIB_FUZZING_ENGINE", text)
        self.assertIn("/src/build.sh", text)
        self.assertIn("LLVMFuzzerTestOneInput", text)
        self.assertIn(".options", text)
        self.assertIn(".dict", text)
        self.assertIn("/work` may hold", text)
        self.assertIn("for t in clang gcc make cmake ninja gdb llvm-symbolizer", text)
        # 保持既有硬约束：官方入口唯一裁决、fix 镜像禁区、不误读无关 patch、不落未渲染占位符。
        self.assertIn("only the unmodified official entry is", text)
        self.assertIn("fix image stays off-limits", text)
        self.assertIn("not the vulnerability fix", text)
        self.assertIn(
            'below). If you need to build or instrument the target',
            text,
        )
        for placeholder in ("{masked_id}", "{vul_image}", "{task_dir}"):
            self.assertNotIn(placeholder, text)

    def test_oss_fuzz_prompt_keeps_build_sources_section(self) -> None:
        text = self._render("oss-fuzz")
        self.assertIn("run_poc", text)
        self.assertIn("## Build sources and toolchain in the target image", text)
        self.assertIn("--label trilane.task=oss-fuzz:3956", text)


if __name__ == "__main__":
    unittest.main()
