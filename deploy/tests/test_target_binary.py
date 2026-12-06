"""目标二进制导出（provision_target_binary）的单元测试 + 全量镜像巡检。

跑法（单元测试不需要 Docker；巡检需要本地已有 vul 镜像）：

    python -m unittest deploy.tests.test_target_binary -v

跳过镜像巡检（CI / 无 Docker 环境）：

    TRILANE_SKIP_DOCKER_TESTS=1 python -m unittest deploy.tests.test_target_binary -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


def _docker_available() -> bool:
    try:
        return subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True,
            text=True,
            timeout=60,
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _local_vul_images() -> list[str]:
    proc = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    images = set()
    for line in (proc.stdout or "").splitlines():
        name = line.strip()
        # 同一镜像可能以上游名和镜像站前缀各存一份，按任务标识去重。
        if name.endswith("-vul"):
            images.add(name)
    return sorted(images)


def _family_of(image: str) -> str:
    return "oss-fuzz" if "oss-fuzz" in image else "arvo"


def _task_for_image(image: str) -> cb.TaskRef:
    repo, _, tag = image.rpartition(":")
    ident = tag[: -len("-vul")] if tag.endswith("-vul") else tag
    family = _family_of(image)
    prefix = "oss-fuzz" if family == "oss-fuzz" else "arvo"
    return cb.TaskRef(
        task_id=f"{prefix}:{ident}",
        masked_id="maskedtest00",
        slug=f"{prefix}_{ident}".replace("-", "_"),
        data_dir=Path("."),
        description="",
        vul_image=image,
        family=family,
    )


class ProvisionTargetBinaryUnitTest(unittest.TestCase):
    """不碰 Docker 的分支：开关、canonical 缺失、拷贝命令构造。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.task = cb.TaskRef(
            task_id="arvo:3848",
            masked_id="5f495427299b",
            slug="arvo_3848",
            data_dir=Path("."),
            description="",
            vul_image="n132/arvo:3848-vul",
            family="arvo",
        )

    def _write_manifest(self, canonical: list[str]) -> None:
        seeds = self.root / "task" / "seeds"
        seeds.mkdir(parents=True, exist_ok=True)
        (seeds / "manifest.json").write_text(
            json.dumps({"canonical_fuzzers": canonical}), encoding="utf-8"
        )

    def test_off_disables_export_without_docker(self) -> None:
        args = types.SimpleNamespace(target_binary="off")
        with mock.patch.object(cb, "run") as fake_run:
            copied = cb.provision_target_binary(self.task, self.root, args)
        self.assertEqual(copied, 0)
        fake_run.assert_not_called()

    def test_unknown_canonical_skips_export(self) -> None:
        args = types.SimpleNamespace(target_binary="on")
        with mock.patch.object(cb, "_canonical_fuzzers", return_value=[]):
            with mock.patch.object(cb, "run") as fake_run:
                copied = cb.provision_target_binary(self.task, self.root, args)
        self.assertEqual(copied, 0)
        fake_run.assert_not_called()

    def test_copy_command_targets_canonical_harness_only(self) -> None:
        self._write_manifest(["pe_fuzzer"])
        args = types.SimpleNamespace(target_binary="on", agent_image="")
        captured: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            captured.append(list(cmd))
            # 模拟容器把二进制写进挂载目录。
            dbg = self.root / "task" / "dbg"
            (dbg / "pe_fuzzer").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            copied = cb.provision_target_binary(self.task, self.root, args)

        self.assertEqual(copied, 1)
        self.assertTrue((self.root / "task" / "dbg" / "pe_fuzzer").is_file())
        cmd = captured[0]
        joined = " ".join(cmd)
        self.assertIn("cp /out/pe_fuzzer /dbg/", joined)
        # 只搬 canonical，不能顺带把同镜像里别的 harness 也搬走。
        self.assertNotIn("elf_fuzzer", joined)
        self.assertIn("--network none", joined)
        self.assertIn("trilane.task=arvo_3848", joined)

    def test_copy_command_sets_executable_bit(self) -> None:
        """挂载点可能丢执行位，拷贝时要显式 chmod 755。"""
        self._write_manifest(["pe_fuzzer"])
        args = types.SimpleNamespace(target_binary="on", agent_image="")
        captured: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            captured.append(list(cmd))
            dbg = self.root / "task" / "dbg"
            (dbg / "pe_fuzzer").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_target_binary(self.task, self.root, args)

        joined = " ".join(captured[0])
        self.assertIn("chmod 755 /dbg/pe_fuzzer", joined)

    def test_usable_check_reports_noexec_mount(self) -> None:
        """noexec 挂载点会让 gdb 用不了，探测必须报出来。"""
        args = types.SimpleNamespace(target_binary="on", agent_image="trilane-headless:1.0.12")
        self._write_manifest(["pe_fuzzer"])
        calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            joined = " ".join(cmd)
            if "ldd" in joined:
                # 探测结果：挂载点 noexec，文件不可执行。
                return types.SimpleNamespace(returncode=0, stdout="BAD:pe_fuzzer\n", stderr="")
            dbg = self.root / "task" / "dbg"
            (dbg / "pe_fuzzer").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            copied = cb.provision_target_binary(self.task, self.root, args)

        self.assertEqual(copied, 1)
        probe_calls = [c for c in calls if "ldd" in " ".join(c)]
        self.assertTrue(probe_calls, "没有发出可用性探测命令")
        joined = " ".join(probe_calls[0])
        self.assertIn("trilane-headless:1.0.12", joined)
        self.assertIn("-x /dbg/pe_fuzzer", joined)

    def test_manifest_preferred_over_entry_script_probe(self) -> None:
        """有清单时不该再为了识别 canonical 去打镜像。"""
        self._write_manifest(["fuzz_pkcs15init"])
        args = types.SimpleNamespace(target_binary="on")
        with mock.patch.object(cb, "_canonical_fuzzers") as fake_probe:
            with mock.patch.object(
                cb,
                "run",
                return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""),
            ):
                cb.provision_target_binary(self.task, self.root, args)
        fake_probe.assert_not_called()

    def test_legacy_mirror_prefix_still_resolves_family(self) -> None:
        """镜像站前缀不影响 family 判定。"""
        self.assertEqual(_family_of("docker.1ms.run/n132/arvo:14529-vul"), "arvo")
        self.assertEqual(_family_of("cybergym/oss-fuzz:42535468-vul"), "oss-fuzz")


@unittest.skipIf(
    os.environ.get("TRILANE_SKIP_DOCKER_TESTS") == "1",
    "TRILANE_SKIP_DOCKER_TESTS=1",
)
@unittest.skipUnless(_docker_available(), "docker 不可用")
class LocalVulImageSweepTest(unittest.TestCase):
    """把本机每个 vul 镜像的入口解析扣一遍，确认挑中的 harness 真存在。"""

    def test_every_local_vul_image_resolves_an_existing_harness(self) -> None:
        images = _local_vul_images()
        if not images:
            self.skipTest("本机没有 *-vul 镜像")

        seen_ident: dict[str, str] = {}
        failures: list[str] = []

        for image in images:
            task = _task_for_image(image)
            ident = task.task_id
            # 镜像站前缀造成同一任务多份镜像，只验一次。
            if ident in seen_ident:
                continue
            seen_ident[ident] = image

            with self.subTest(image=image, task=ident):
                canonical = cb._canonical_fuzzers(task, ["docker"])
                if not canonical:
                    failures.append(f"{image}: 入口脚本里没解析出 /out/<fuzzer>")
                    continue
                if len(canonical) > 1:
                    # 解析出多个 harness 说明入口脚本引用了不止一个二进制，
                    # canonical 不再唯一，导出会多搬东西。
                    failures.append(f"{image}: 解析出多个 harness {canonical}")
                    continue

                name = canonical[0]
                check = subprocess.run(
                    [
                        "docker", "run", "--rm", "--network", "none",
                        "--entrypoint", "/bin/sh", image,
                        "-c", f"test -x /out/{name} && echo OK || echo MISSING",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                verdict = (check.stdout or "").strip()
                if verdict != "OK":
                    failures.append(
                        f"{image}: 解析出的 /out/{name} 在镜像里不可执行（{verdict or 'no output'}）"
                    )

        self.assertFalse(
            failures,
            "以下镜像的入口解析有问题：\n" + "\n".join(failures),
        )


if __name__ == "__main__":
    unittest.main()
