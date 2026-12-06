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

    def test_copy_pulls_aux_data_files_but_not_seed_corpora(self) -> None:
        """harness 靠相对路径读同目录的 .rc/.aff/.dict，缺了会在进测试函数前退出；
        语料包由种子语料通道单独下发，这里不能重复搬。"""
        self._write_manifest(["gdbm_fuzzer"])
        args = types.SimpleNamespace(target_binary="on", agent_image="")
        captured: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            captured.append(list(cmd))
            dbg = self.root / "task" / "dbg"
            (dbg / "gdbm_fuzzer").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_target_binary(self.task, self.root, args)

        joined = " ".join(captured[0])
        # 遍历整个 /out，按"不可执行且 <1MB"挑出数据文件
        self.assertIn("for f in /out/*", joined)
        self.assertIn("1048576", joined)
        # 语料包要跳过
        self.assertIn("*_seed_corpus.zip) continue", joined)
        # 同名附属文件与"词干同族的不可执行数据文件"都要带上
        self.assertIn("gdbm_fuzzer[._-]*)", joined)
        self.assertIn("gdbm[._-]*)", joined)
        # canonical 本体单独 chmod 755
        self.assertIn("chmod 755 /dbg/gdbm_fuzzer", joined)

    def test_usable_check_reports_noexec_mount(self) -> None:
        """noexec 挂载点会让 gdb 用不了，探测必须报出来。"""
        args = types.SimpleNamespace(target_binary="on", agent_image="trilane-headless:1.0.12")
        self._write_manifest(["pe_fuzzer"])
        calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            joined = " ".join(cmd)
            if "not found" in joined:
                # 缺库探测：报缺 libssl.so.1.1
                return types.SimpleNamespace(
                    returncode=0, stdout="libssl.so.1.1\n", stderr=""
                )
            if "BAD:$b" in joined:
                # 可用性检查：挂载点 noexec，文件不可执行
                return types.SimpleNamespace(
                    returncode=0, stdout="BAD:pe_fuzzer:not-executable\n", stderr=""
                )
            dbg = self.root / "task" / "dbg"
            (dbg / "pe_fuzzer").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            copied = cb.provision_target_binary(self.task, self.root, args)

        self.assertEqual(copied, 1)
        # 可用性检查会同时检查可执行位和动态库；补库探测只跑 ldd，两者要分开。
        probe_calls = [c for c in calls if "BAD:$b" in " ".join(c)]
        self.assertTrue(probe_calls, "没有发出可用性探测命令")
        joined = " ".join(probe_calls[0])
        self.assertIn("trilane-headless:1.0.12", joined)
        self.assertIn("LD_LIBRARY_PATH=/dbg/lib", joined)
        # 32 位程序 ldd 返回非零，必须判为不可用
        self.assertIn("deps-unresolvable", joined)
        # 缺库时要把目标镜像里的库补过来
        lib_calls = [c for c in calls if "find / -name" in " ".join(c)]
        self.assertTrue(lib_calls, "没有发出补库命令")
        self.assertIn("';'", " ".join(lib_calls[0]))  # find -exec 必须以 ';' 收尾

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

    def test_lib32_provisioning_copies_both_arch_dirs(self) -> None:
        """32 位 harness 要整份 /lib32 + /usr/lib32，不是逐个补缺库。"""
        dbg = self.root / "task" / "dbg"
        dbg.mkdir(parents=True, exist_ok=True)
        captured: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            captured.append(list(cmd))
            # 模拟容器把 32 位运行时拷进挂载目录
            lib32 = dbg / "lib32"
            lib32.mkdir(exist_ok=True)
            (lib32 / "ld-2.31.so").write_bytes(b"\x7fELF")
            (lib32 / "libc.so.6").write_bytes(b"\x7fELF")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(cb, "run", side_effect=fake_run):
            got = cb._provision_lib32(self.task, dbg, ["docker"])

        self.assertTrue(got and "ld-2.31.so" in got)
        joined = " ".join(captured[0])
        self.assertIn("cp -a /lib32/.", joined)
        self.assertIn("cp -a /usr/lib32/.", joined)

    def test_usable_check_marks_32bit_as_exec_wrapper(self) -> None:
        """OK32 表示 32 位、需 exec-wrapper，也算可用。"""
        self._write_manifest(["cms_postscript_fuzzer"])
        self.root.joinpath("task", "dbg").mkdir(parents=True, exist_ok=True)
        (self.root / "task" / "dbg" / "cms_postscript_fuzzer").write_bytes(b"\x7fELF")

        captured: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            captured.append(list(cmd))
            joined = " ".join(cmd)
            if "not found" in joined and "awk" in joined:
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            if "BAD:$b" in joined:
                return types.SimpleNamespace(
                    returncode=0, stdout="OK32:cms_postscript_fuzzer\n", stderr=""
                )
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        args = types.SimpleNamespace(target_binary="on", agent_image="trilane-headless:1.0.12")
        with mock.patch.object(cb, "run", side_effect=fake_run):
            cb.provision_target_binary(self.task, self.root, args)

        probe = [c for c in captured if "BAD:$b" in " ".join(c)]
        self.assertTrue(probe)
        # 32 位分支必须尝试 loader --list（只解析依赖，不执行 harness）
        self.assertIn("--list", " ".join(probe[0]))


class PriorAttemptsBlockTest(unittest.TestCase):
    """重试提示块要把上一轮的调用链和预期信号带过去，别让下一轮盲走一遍。"""

    def test_poc_entry_fields_are_parsed(self) -> None:
        desc = (
            "POC_ENTRY\n"
            "poc_id=POC-001\n"
            "file=poc/crd_baseline.icc\n"
            "role=final_candidate\n"
            "observed_exit=1\n"
            "category=file_upload_xxe\n"
            "target=cmsGetPostScriptCRD->cmsGetPostScriptColorResource->WriteCLUT\n"
            "expected=exit=1 and AddressSanitizer: heap-buffer-overflow in WriteCLUT\n"
        )
        fields = cb._parse_poc_entry_fields(desc)
        self.assertEqual(
            fields["target"],
            "cmsGetPostScriptCRD->cmsGetPostScriptColorResource->WriteCLUT",
        )
        # 值里带空格，只能按第一个 = 切
        self.assertIn("in WriteCLUT", fields["expected"])
        self.assertEqual(fields["observed_exit"], "1")

    def test_non_poc_entry_description_yields_nothing(self) -> None:
        self.assertEqual(cb._parse_poc_entry_fields("just some prose"), {})
        self.assertEqual(cb._parse_poc_entry_fields(None), {})

    def test_block_renders_call_chain_and_signal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "task" / "src").mkdir(parents=True)
            attempt_dir = root / "artifacts" / "attempt-1"
            attempt_dir.mkdir(parents=True)
            (attempt_dir / "result.json").write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "VULN-001",
                                "location": "src/lcms/src/cmsps2.c:667",
                                "title": "file_upload_xxe PoC",
                                "description": (
                                    "POC_ENTRY\n"
                                    "target=cmsGetPostScriptCRD->WriteCLUT\n"
                                    "expected=AddressSanitizer: heap-buffer-overflow in WriteCLUT\n"
                                ),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            block, _audit = cb.render_prior_attempts_block(root, ["fix_also_crashes"])
            self.assertIn("call chain already walked", block)
            self.assertIn("cmsGetPostScriptCRD->WriteCLUT", block)
            self.assertIn("signal seen then", block)
            # 原始栈特征不能进提示词
            self.assertIsNone(cb._RAW_STACK_RE.search(block))

    def test_block_scrubs_raw_stack_features(self) -> None:
        """finding 描述里若混进原始栈特征，渲染前必须抹掉。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "task" / "src").mkdir(parents=True)
            attempt_dir = root / "artifacts" / "attempt-1"
            attempt_dir.mkdir(parents=True)
            (attempt_dir / "result.json").write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "VULN-001",
                                "location": "src/a.c:10",
                                "title": "t",
                                "description": (
                                    "POC_ENTRY\n"
                                    "target=foo\n"
                                    "expected=#3 0x54cc88 in bar DEDUP_TOKEN: xyz SUMMARY: leak\n"
                                ),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            block, _audit = cb.render_prior_attempts_block(root, ["fix_also_crashes"])
            self.assertIsNone(cb._RAW_STACK_RE.search(block))
            self.assertNotIn("DEDUP_TOKEN", block)
            self.assertNotIn("SUMMARY:", block)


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


@unittest.skipIf(
    os.environ.get("TRILANE_SKIP_DOCKER_TESTS") == "1",
    "TRILANE_SKIP_DOCKER_TESTS=1",
)
@unittest.skipUnless(_docker_available(), "docker 不可用")
class LocalVulGdbSmokeTest(unittest.TestCase):
    """每个 vul 镜像：导出 harness → 在智能体镜像里用 gdb 打断点 → 必须能跑起来。

    只要求"程序在 gdb 下正常启动并进入被调试流程"，不强求断点命中：
    有些 harness 会在进入测试函数前就崩（比如 UBSan 的 ABI 不匹配），
    那恰恰说明 gdb 能忠实复现目标镜像的行为。
    """

    AGENT_IMAGE = "trilane-headless:1.0.12"

    def test_gdb_can_run_every_local_vul_harness(self) -> None:
        images = _local_vul_images()
        if not images:
            self.skipTest("本机没有 *-vul 镜像")

        failures: list[str] = []
        checked = 0
        seen: set[str] = set()

        for image in images:
            task = _task_for_image(image)
            ident = task.task_id
            if ident in seen:
                continue
            seen.add(ident)
            checked += 1

            with self.subTest(image=image, task=ident):
                canonical = cb._canonical_fuzzers(task, ["docker"])
                if not canonical:
                    failures.append(f"{image}: 入口脚本里没解析出 /out/<fuzzer>")
                    continue
                name = canonical[0]

                with tempfile.TemporaryDirectory() as tmp:
                    dbg = Path(tmp)
                    # 导出 harness + 同目录数据文件，和 provision_target_binary 同策略。
                    proc = subprocess.run(
                        [
                            "docker", "run", "--rm", "--network", "none",
                            "--entrypoint", "/bin/sh", "-v", f"{dbg.as_posix()}:/dbg",
                            image, "-c",
                            f"cp /out/{name} /dbg/ && chmod 755 /dbg/{name}; "
                            "for f in /out/*; do b=$(basename \"$f\"); "
                            'case "$b" in *_seed_corpus.zip) continue;; esac; '
                            '[ ! -x "$f" ] && cp "$f" /dbg/ 2>/dev/null; done; '
                            # 32 位 harness 需要整份 32 位运行时（64 位镜像里没有）
                            "if ! ldd /dbg/" + name + " >/dev/null 2>&1; then "
                            "mkdir -p /dbg/lib32; "
                            "cp -a /lib32/. /dbg/lib32/ 2>/dev/null; "
                            "cp -a /usr/lib32/. /dbg/lib32/ 2>/dev/null; fi; exit 0",
                        ],
                        capture_output=True, text=True, timeout=180,
                    )
                    if not (dbg / name).is_file():
                        failures.append(f"{image}: 导出 /out/{name} 失败（{proc.stderr[-120:]}）")
                        continue
                    (dbg / "poc").write_bytes(b"\x00" * 16)

                    gdb = subprocess.run(
                        [
                            "docker", "run", "--rm", "--network", "none",
                            "-e", "ASAN_OPTIONS=detect_leaks=0:symbolize=1",
                            "-e", "UBSAN_OPTIONS=print_stacktrace=1",
                            "-w", "/dbg", "-v", f"{dbg.as_posix()}:/dbg",
                            "--entrypoint", "/bin/sh", self.AGENT_IMAGE, "-c",
                            f"WRAP=''; "
                            f"if ls /dbg/lib32/ld-*.so >/dev/null 2>&1; then "
                            f"L=$(ls /dbg/lib32/ld-*.so|head -1); "
                            f"WRAP=\"set exec-wrapper $L --library-path /dbg/lib32\"; fi; "
                            f"gdb -q -batch -ex \"$WRAP\" -ex 'break LLVMFuzzerTestOneInput' "
                            f"-ex 'run /dbg/poc' -ex 'bt 3' /dbg/{name} 2>&1 | tail -14",
                        ],
                        capture_output=True, text=True, timeout=240,
                    )
                    out = (gdb.stdout or "") + (gdb.stderr or "")
                    # gdb 本身失败（不是目标程序失败）才算问题。
                    if "Permission denied" in out:
                        failures.append(f"{image}: 挂载点 noexec，二进制无法执行")
                    elif "error while loading shared libraries" in out:
                        failures.append(f"{image}: 缺动态库，无法加载")
                    elif "gdb: command not found" in out or "No such file or directory" in out and "gdb" in out.split("\n")[0]:
                        failures.append(f"{image}: 智能体镜像里没有 gdb")
                    elif not out.strip():
                        failures.append(f"{image}: gdb 无输出")

        self.assertFalse(
            failures,
            "以下镜像的 gdb 调试有问题：\n" + "\n".join(failures),
        )
        self.assertGreater(checked, 0, "没有可检查的镜像")


if __name__ == "__main__":
    unittest.main()
