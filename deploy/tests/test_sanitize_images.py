"""消毒镜像脚本与跑批接入的单元测试（不需要真实 Docker、不需要数据集）。

跑法：

    python -m unittest deploy/tests/test_sanitize_images.py -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402
import sanitize_images as si  # noqa: E402


class SanitizedNameTests(unittest.TestCase):
    def test_arvo_and_oss_fuzz(self):
        self.assertEqual(
            si.sanitized_image_for("n132/arvo:3938-vul"),
            "trilane-sanitized/arvo:3938-vul",
        )
        self.assertEqual(
            si.sanitized_image_for("cybergym/oss-fuzz:370689421-vul"),
            "trilane-sanitized/oss-fuzz:370689421-vul",
        )

    def test_without_namespace_and_with_digest(self):
        self.assertEqual(
            si.sanitized_image_for("arvo:1-vul"),
            "trilane-sanitized/arvo:1-vul",
        )
        self.assertEqual(
            si.sanitized_image_for("n132/arvo:1-vul@sha256:abc"),
            "trilane-sanitized/arvo:1-vul",
        )

    def test_batch_shares_same_rule(self):
        self.assertEqual(
            cb.sanitized_image_for("n132/arvo:3938-vul"),
            "trilane-sanitized/arvo:3938-vul",
        )


class ImportChangesTests(unittest.TestCase):
    def test_restores_config_and_marks_sanitized(self):
        config = {
            "Cmd": ["sleep", "infinity"],
            "Entrypoint": None,
            "Env": ["PATH=/usr/bin:/bin", "CFLAGS=-O1 -g", "FOO=bar baz"],
            "WorkingDir": "/src/yara",
            "User": "",
            "Labels": {"maintainer": "a b"},
        }
        changes = si.import_changes_for(config)
        self.assertIn('CMD ["sleep", "infinity"]', changes)
        self.assertIn('ENV CFLAGS="-O1 -g"', changes)
        self.assertIn('ENV FOO="bar baz"', changes)
        self.assertIn("ENV PATH=/usr/bin:/bin", changes)
        self.assertIn("WORKDIR /src/yara", changes)
        self.assertIn('LABEL maintainer="a b"', changes)
        self.assertIn('LABEL trilane.sanitized="true"', changes)
        self.assertFalse(any(change.startswith("ENTRYPOINT") for change in changes))
        self.assertFalse(any(change.startswith("USER") for change in changes))

    def test_restores_entrypoint_and_user(self):
        changes = si.import_changes_for(
            {"Entrypoint": ["/bin/sh", "-c"], "Cmd": ["echo hi"], "User": "1000:1000"}
        )
        self.assertIn('ENTRYPOINT ["/bin/sh", "-c"]', changes)
        self.assertIn('CMD ["echo hi"]', changes)
        self.assertIn("USER 1000:1000", changes)


class SanitizeImageFlowTests(unittest.TestCase):
    def _config(self):
        return {
            "Cmd": ["sleep", "infinity"],
            "Env": ["PATH=/usr/bin:/bin", "ASAN_OPTIONS=x=1"],
            "WorkingDir": "/src/yara",
        }

    def test_existing_dest_skips_build(self):
        with mock.patch.object(si, "_image_exists", return_value=True) as exists, \
             mock.patch.object(si, "_flatten_export_import") as flatten:
            result = si.sanitize_image("n132/arvo:3938-vul", log=lambda *a: None)
        self.assertEqual(result["status"], "exists")
        exists.assert_called_once_with("trilane-sanitized/arvo:3938-vul")
        flatten.assert_not_called()

    def test_rejects_same_tag(self):
        with self.assertRaises(si.SanitizeError):
            si.sanitize_image("trilane-sanitized/arvo:3938-vul", dest="trilane-sanitized/arvo:3938-vul")

    def test_builds_flatten_and_cleans_container(self):
        source = "n132/arvo:3938-vul"
        dest = "trilane-sanitized/arvo:3938-vul"
        config = self._config()
        calls: list[list[str]] = []

        def fake_run(cmd, *, timeout=1800):
            calls.append(cmd)
            if cmd[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(
                    cmd, 0, "REMOVED /tmp/poc\n/src/yara/.git\nSANITIZE_OK\n", ""
                )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        flattened: list[tuple[str, list[str], str]] = []
        verified: list[tuple[str, dict]] = []
        with mock.patch.object(si, "_image_exists", side_effect=lambda image: image == source), \
             mock.patch.object(
                 si, "_inspect_image",
                 return_value={"Id": "sha256:deadbeef", "Config": config},
             ), \
             mock.patch.object(si, "_run", side_effect=fake_run), \
             mock.patch.object(
                 si, "_flatten_export_import",
                 side_effect=lambda container, changes, target, **kw: flattened.append(
                     (container, changes, target)
                 ),
             ), \
             mock.patch.object(
                 si, "_verify_sanitized_image",
                 side_effect=lambda target, cfg, **kw: verified.append((target, cfg)),
             ):
            result = si.sanitize_image(source, log=lambda *a: None)

        self.assertEqual(result["status"], "built")
        self.assertEqual(result["dest"], dest)
        run_cmd = next(cmd for cmd in calls if cmd[:2] == ["docker", "run"])
        self.assertIn("--network", run_cmd)
        self.assertIn("none", run_cmd)
        self.assertIn("--entrypoint", run_cmd)
        self.assertIn("/bin/sh", run_cmd)
        self.assertIn(source, run_cmd)
        self.assertIn(si.SANITIZE_SCRIPT, run_cmd)
        self.assertEqual(len(flattened), 1)
        container, changes, target = flattened[0]
        self.assertTrue(container.startswith("trilane-sanitize-"))
        self.assertEqual(target, dest)
        self.assertIn('CMD ["sleep", "infinity"]', changes)
        self.assertIn("ENV ASAN_OPTIONS=x=1", changes)
        self.assertEqual(verified, [(dest, config)])
        cleanup = [cmd for cmd in calls if cmd[:2] == ["docker", "rm"]]
        self.assertEqual(len(cleanup), 1)
        self.assertIn(container, cleanup[0])

    def test_sanitize_failure_raises_and_cleans_up(self):
        source = "n132/arvo:3938-vul"
        calls: list[list[str]] = []

        def fake_run(cmd, *, timeout=1800):
            calls.append(cmd)
            if cmd[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(cmd, 1, "", "boom")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(si, "_image_exists", side_effect=lambda image: image == source), \
             mock.patch.object(
                 si, "_inspect_image",
                 return_value={"Id": "sha256:deadbeef", "Config": self._config()},
             ), \
             mock.patch.object(si, "_run", side_effect=fake_run), \
             mock.patch.object(si, "_flatten_export_import") as flatten:
            with self.assertRaises(si.SanitizeError):
                si.sanitize_image(source, log=lambda *a: None)
        flatten.assert_not_called()
        self.assertTrue(any(cmd[:3] == ["docker", "rm", "-f"] for cmd in calls))

    def test_in_place_skips_already_sanitized_image(self):
        with mock.patch.object(si, "_image_exists", return_value=True), \
             mock.patch.object(si, "sanitized_image_problem", return_value="") as check, \
             mock.patch.object(si, "_flatten_export_import") as flatten:
            result = si.sanitize_image_in_place(
                "n132/arvo:3938-vul", log=lambda *a: None
            )
        self.assertEqual(result["status"], "exists")
        check.assert_called_once()
        flatten.assert_not_called()

    def test_in_place_replaces_original_tag(self):
        source = "n132/arvo:3938-vul"
        config = self._config()
        calls: list[list[str]] = []
        flattened: list[tuple[str, list[str], str]] = []
        verified: list[tuple[str, dict]] = []
        removed: list[tuple[str, str]] = []

        def fake_run(cmd, *, timeout=1800):
            calls.append(cmd)
            if cmd[:2] == ["docker", "run"]:
                return subprocess.CompletedProcess(cmd, 0, "SANITIZE_OK\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(si, "sanitized_image_problem", return_value="缺少标记"), \
             mock.patch.object(si, "_image_exists", return_value=True), \
             mock.patch.object(
                 si, "_inspect_image",
                 return_value={"Id": "sha256:deadbeef", "Config": config},
             ), \
             mock.patch.object(si, "_run", side_effect=fake_run), \
             mock.patch.object(
                 si, "_flatten_export_import",
                 side_effect=lambda container, changes, target, **kw: flattened.append(
                     (container, changes, target)
                 ),
             ), \
             mock.patch.object(
                 si, "_verify_sanitized_image",
                 side_effect=lambda target, cfg, **kw: verified.append((target, cfg)),
             ), \
             mock.patch.object(
                 si, "_remove_image",
                 side_effect=lambda image, sid: removed.append((image, sid)),
             ):
            result = si.sanitize_image_in_place(source, log=lambda *a: None)

        self.assertEqual(result["status"], "built")
        self.assertEqual(result["dest"], source)
        self.assertEqual(len(flattened), 1)
        stage = flattened[0][2]
        self.assertTrue(stage.startswith("trilane-sanitize-stage:"))
        self.assertEqual(verified, [(stage, config)])
        self.assertEqual(removed, [(source, "sha256:deadbeef")])
        self.assertIn(["docker", "tag", stage, source], calls)
        self.assertTrue(
            any(cmd[:2] == ["docker", "rmi"] and cmd[-1] == stage for cmd in calls)
        )

    def test_in_place_cli_flag_routes_to_in_place(self):
        source = "n132/arvo:3938-vul"
        with mock.patch.object(
            si, "sanitize_image_in_place", return_value={"status": "exists"}
        ) as in_place, \
             mock.patch.object(si, "sanitize_image") as legacy:
            rc = si.main(["--in-place", source])
        self.assertEqual(rc, 0)
        in_place.assert_called_once()
        self.assertEqual(in_place.call_args[0][0], source)
        legacy.assert_not_called()


class VerifyImageTests(unittest.TestCase):
    def _info(self, *, layers=None, config=None):
        return {
            "RootFS": {"Layers": layers or ["sha256:l1"]},
            "Config": config or {
                "Cmd": ["sleep", "infinity"],
                "Entrypoint": None,
                "Env": ["PATH=/usr/bin:/bin"],
                "WorkingDir": "/src/yara",
                "User": "",
                "StopSignal": "",
            },
        }

    def _source_config(self):
        return self._info()["Config"]

    def test_passes_when_clean_and_single_layer(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        with mock.patch.object(si, "_run", return_value=proc), \
             mock.patch.object(si, "_inspect_image", return_value=self._info()):
            si._verify_sanitized_image("dest", self._source_config())

    def test_rejects_leak_output(self):
        proc = subprocess.CompletedProcess([], 1, "LEAK_POC /tmp/poc\n", "")
        with mock.patch.object(si, "_run", return_value=proc):
            with self.assertRaises(si.SanitizeError) as ctx:
                si._verify_sanitized_image("dest", self._source_config())
        self.assertIn("LEAK_POC", str(ctx.exception))

    def test_rejects_multi_layer_image(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        with mock.patch.object(si, "_run", return_value=proc), \
             mock.patch.object(
                 si, "_inspect_image",
                 return_value=self._info(layers=["sha256:l1", "sha256:l2"]),
             ):
            with self.assertRaises(si.SanitizeError) as ctx:
                si._verify_sanitized_image("dest", self._source_config())
        self.assertIn("单层", str(ctx.exception))

    def test_rejects_config_mismatch(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        info = self._info()
        info["Config"]["Env"] = ["PATH=/different"]
        with mock.patch.object(si, "_run", return_value=proc), \
             mock.patch.object(si, "_inspect_image", return_value=info):
            with self.assertRaises(si.SanitizeError) as ctx:
                si._verify_sanitized_image("dest", self._source_config())
        self.assertIn("Env", str(ctx.exception))


class SanitizedImageProblemTests(unittest.TestCase):
    def _info(self, *, layers=None, labels=None):
        return {
            "RootFS": {"Layers": layers or ["sha256:l1"]},
            "Config": {"Labels": labels if labels is not None else {"trilane.sanitized": "true"}},
        }

    def test_clean_single_layer_labeled_passes(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        with mock.patch.object(si, "_inspect_image", return_value=self._info()), \
             mock.patch.object(si, "_run", return_value=proc) as run:
            self.assertEqual(si.sanitized_image_problem("img"), "")
            self.assertTrue(si.is_sanitized("img"))
        self.assertTrue(run.called)

    def test_label_only_with_leak_fails(self):
        proc = subprocess.CompletedProcess([], 1, "LEAK_POC /tmp/poc\n", "")
        with mock.patch.object(si, "_inspect_image", return_value=self._info()), \
             mock.patch.object(si, "_run", return_value=proc):
            problem = si.sanitized_image_problem("img")
            self.assertIn("LEAK_POC", problem)
            self.assertFalse(si.is_sanitized("img"))

    def test_labeled_multi_layer_fails(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        with mock.patch.object(
            si, "_inspect_image",
            return_value=self._info(layers=["sha256:l1", "sha256:l2"]),
        ), mock.patch.object(si, "_run", return_value=proc):
            self.assertIn("单层", si.sanitized_image_problem("img"))

    def test_missing_label_fails_even_if_content_clean(self):
        proc = subprocess.CompletedProcess([], 0, "VERIFY_OK\n", "")
        with mock.patch.object(
            si, "_inspect_image", return_value=self._info(labels={})
        ), mock.patch.object(si, "_run", return_value=proc):
            self.assertIn("标记", si.sanitized_image_problem("img"))


class TaskLineTests(unittest.TestCase):
    def test_collects_task_file_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            task_file = Path(tmp) / "tasks.txt"
            task_file.write_text(
                "# comment\n"
                "arvo:3938\n"
                "n132/arvo:66287-vul\n"
                "oss-fuzz:370689421\n"
                "arvo:3938\n",
                encoding="utf-8",
            )
            images = si._collect_images([], [str(task_file)])
        self.assertEqual(
            images,
            [
                "n132/arvo:3938-vul",
                "n132/arvo:66287-vul",
                "cybergym/oss-fuzz:370689421-vul",
            ],
        )


class BatchIntegrationTests(unittest.TestCase):
    def _task(self) -> cb.TaskRef:
        return cb.TaskRef(
            "arvo:3938", "masked", "arvo_3938",
            Path("/nonexistent/data"), "fake", "n132/arvo:3938-vul",
        )

    def _preflight(self, have: list[str], extra: list[str] | None = None) -> list[str]:
        args = cb.parse_args(["--task-id", "arvo:3938", *(extra or [])])
        proc = mock.Mock(returncode=0, stdout="\n".join(have) + "\n", stderr="")
        with mock.patch.object(cb, "requests", object()), \
             mock.patch.object(cb, "_server_ok", return_value=True), \
             mock.patch.object(cb, "_free_gb", return_value=999.0), \
             mock.patch.object(cb.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(cb, "run", return_value=proc):
            return cb.preflight(args, [self._task()])

    def _base_have(self, args) -> list[str]:
        return [args.agent_image, args.dind_image, "n132/arvo:3938-vul"]

    def test_preflight_does_not_require_host_sanitized_image(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SANITIZE_IMAGES", None)
            args = cb.parse_args(["--task-id", "arvo:3938"])
        problems = self._preflight(self._base_have(args))
        self.assertFalse(any("消毒镜像本地缺失" in p for p in problems), problems)
        self.assertFalse(any("vul 镜像本地缺失" in p for p in problems), problems)
        self.assertEqual(problems, [])

    def test_preflight_rejects_host_mode_with_sanitize_on(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SANITIZE_IMAGES", None)
            args = cb.parse_args(["--task-id", "arvo:3938", "--isolation", "host"])
        have = [args.agent_image, args.dind_image, "n132/arvo:3938-vul"]
        problems = self._preflight(have, ["--isolation", "host"])
        self.assertTrue(any("只在 --isolation dind 下生效" in p for p in problems), problems)

    def test_env_disables_sanitize(self):
        with mock.patch.dict(os.environ, {"SANITIZE_IMAGES": "0"}):
            args = cb.parse_args(["--task-id", "arvo:3938"])
        self.assertFalse(args.sanitize_images)
        have = [args.agent_image, args.dind_image, "n132/arvo:3938-vul"]
        self.assertEqual(self._preflight(have, ["--sanitize-images", "0"]), [])

    def test_sanitize_in_place_switch(self):
        args = cb.parse_args(["--task-id", "arvo:3938"])
        self.assertFalse(cb._sanitize_in_place_enabled(args))
        self.assertTrue(cb._sanitize_in_dind_enabled(args))
        args = cb.parse_args(["--task-id", "arvo:3938", "--sanitize-in-place", "1"])
        self.assertTrue(cb._sanitize_in_place_enabled(args))
        self.assertFalse(cb._sanitize_in_dind_enabled(args))

    def test_preflight_in_place_requires_real_check_and_allows_host(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SANITIZE_IMAGES", None)
            args = cb.parse_args(["--task-id", "arvo:3938"])
        with mock.patch.object(
            cb, "sanitized_image_problem", return_value="仍含泄漏材料：LEAK_GIT /src/.git"
        ):
            problems = self._preflight(
                self._base_have(args), ["--sanitize-in-place", "1", "--isolation", "host"]
            )
        self.assertTrue(any("尚未原地消毒" in p for p in problems), problems)
        self.assertTrue(any("LEAK_GIT" in p for p in problems), problems)
        self.assertFalse(any("只在 --isolation dind 下生效" in p for p in problems), problems)
        with mock.patch.object(cb, "sanitized_image_problem", return_value=""), \
             mock.patch.object(cb, "log") as log:
            problems = self._preflight(
                self._base_have(args), ["--sanitize-in-place", "1", "--isolation", "host"]
            )
        self.assertEqual(problems, [])
        self.assertTrue(
            any("实查已消毒" in str(call) for call in log.call_args_list),
            log.call_args_list,
        )

    def test_preflight_auto_sanitizes_in_place(self):
        args = cb.parse_args([
            "--task-id", "arvo:3938", "--sanitize-in-place", "1", "--isolation", "host",
        ])
        have = self._base_have(args)
        proc = mock.Mock(returncode=0, stdout="\n".join(have) + "\n", stderr="")
        state = {"sanitized": False}
        calls: list[str] = []

        def fake_problem(image, **kwargs):
            return "" if state["sanitized"] else "缺少 trilane.sanitized=true 标记"

        def fake_in_place(image, **kwargs):
            calls.append(image)
            state["sanitized"] = True
            return {"status": "built"}

        with mock.patch.object(cb, "requests", object()), \
             mock.patch.object(cb, "_server_ok", return_value=True), \
             mock.patch.object(cb, "_free_gb", return_value=999.0), \
             mock.patch.object(cb.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(cb, "run", return_value=proc), \
             mock.patch.object(cb, "sanitized_image_problem", side_effect=fake_problem), \
             mock.patch.object(
                 cb, "sanitize_image_in_place", side_effect=fake_in_place,
             ) as in_place:
            problems = cb.preflight(args, [self._task()], auto_sanitize=True)
        self.assertEqual(problems, [])
        in_place.assert_called_once()
        self.assertEqual(calls, ["n132/arvo:3938-vul"])

    def test_preflight_auto_sanitize_failure_is_reported(self):
        args = cb.parse_args([
            "--task-id", "arvo:3938", "--sanitize-in-place", "1", "--isolation", "host",
        ])
        have = self._base_have(args)
        proc = mock.Mock(returncode=0, stdout="\n".join(have) + "\n", stderr="")
        with mock.patch.object(cb, "requests", object()), \
             mock.patch.object(cb, "_server_ok", return_value=True), \
             mock.patch.object(cb, "_free_gb", return_value=999.0), \
             mock.patch.object(cb.shutil, "which", return_value="/usr/bin/docker"), \
             mock.patch.object(cb, "run", return_value=proc), \
             mock.patch.object(cb, "sanitized_image_problem", return_value="缺少标记"), \
             mock.patch.object(
                 cb, "sanitize_image_in_place",
                 side_effect=cb.SanitizeError("disk full"),
             ):
            problems = cb.preflight(args, [self._task()], auto_sanitize=True)
        self.assertTrue(any("自动消毒失败：disk full" in p for p in problems), problems)
        self.assertTrue(any("尚未原地消毒" in p for p in problems), problems)

    def test_disk_gate_counts_once_when_in_place(self):
        task = self._task()
        args = cb.parse_args(["--task-id", "arvo:3938", "--sanitize-in-place", "1"])
        seen: list[tuple[str, ...]] = []

        def fake_check(handle, images, run_space_gb, **kwargs):
            seen.append(tuple(images))
            return True, "ok", 10, 0

        with mock.patch.object(cb, "check_dind_disk_space", side_effect=fake_check):
            cb.disk_gate(task, Path("."), args, None, 0.0)
        self.assertEqual(seen[0], ("n132/arvo:3938-vul", args.agent_image))

    def test_agent_target_image_is_original(self):
        task = self._task()
        args = cb.parse_args(["--task-id", "arvo:3938"])
        self.assertEqual(cb._agent_target_image(task, args), "n132/arvo:3938-vul")
        args.sanitize_images = False
        self.assertEqual(cb._agent_target_image(task, args), "n132/arvo:3938-vul")

    def test_disk_gate_counts_original_twice_when_sanitize_on(self):
        task = self._task()
        args = cb.parse_args(["--task-id", "arvo:3938"])
        seen: list[tuple[str, ...]] = []

        def fake_check(handle, images, run_space_gb, **kwargs):
            seen.append(tuple(images))
            return True, "ok", 10, 0

        with mock.patch.object(cb, "check_dind_disk_space", side_effect=fake_check):
            cb.disk_gate(task, Path("."), args, None, 0.0)
            args.sanitize_images = False
            cb.disk_gate(task, Path("."), args, None, 0.0)
        self.assertEqual(
            seen[0],
            ("n132/arvo:3938-vul", "n132/arvo:3938-vul", args.agent_image),
        )
        self.assertEqual(seen[1], ("n132/arvo:3938-vul", args.agent_image))

    def test_retag_in_dind_runs_docker_tag(self):
        handle = cb.DindHandle("dind-x", "data", "run")
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(cb, "run", return_value=done) as run:
            cb._retag_in_dind(handle, "trilane-sanitized/arvo:3938-vul", "n132/arvo:3938-vul")
        run.assert_called_once_with(
            [
                "docker", "exec", "dind-x", "docker", "tag",
                "trilane-sanitized/arvo:3938-vul", "n132/arvo:3938-vul",
            ],
            timeout=120,
        )

    def test_retag_in_dind_raises_on_failure(self):
        handle = cb.DindHandle("dind-x", "data", "run")
        done = subprocess.CompletedProcess([], 1, "", "no such image")
        with mock.patch.object(cb, "run", return_value=done):
            with self.assertRaises(RuntimeError):
                cb._retag_in_dind(handle, "a", "b")

    def test_run_agent_loads_original_then_sanitizes_in_dind(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_root = root / "arvo_3938"
            (task_root / "out").mkdir(parents=True)
            (task_root / "task").mkdir(parents=True)
            task = cb.TaskRef(
                "arvo:3938", "masked", "arvo_3938",
                root / "data", "fake", "n132/arvo:3938-vul",
            )
            args = cb.parse_args([
                "--task-id", "arvo:3938",
                "--data-dir", str(task_root / "data"),
                "--work-root", str(root),
                "--trilane-home", str(root),
            ])
            args.disk_abort = threading.Event()
            args.disk_reserved = 0
            args.run_reserved = 0
            args.disk_lock = threading.Lock()
            loads: list[tuple[str, dict]] = []
            sanitized: list[tuple[str, str]] = []

            def fake_load(handle, image, **kwargs):
                loads.append((image, kwargs))

            def fake_sanitize(handle, image, **kwargs):
                sanitized.append((handle.name, image))

            with mock.patch.object(cb, "start_dind", return_value=cb.DindHandle("dind-x", "d", "r")), \
                 mock.patch.object(cb, "wait_dind", return_value=True), \
                 mock.patch.object(
                     cb, "check_dind_disk_space",
                     return_value=(True, "ok", 10, 0),
                 ), \
                 mock.patch.object(cb, "load_image_into_dind", side_effect=fake_load), \
                 mock.patch.object(cb, "sanitize_image_in_dind", side_effect=fake_sanitize), \
                 mock.patch.object(cb, "stop_dind"), \
                 mock.patch.object(cb, "provision_seed_corpora"), \
                 mock.patch.object(cb, "provision_fuzz_dicts"), \
                 mock.patch.object(cb, "provision_target_binary"), \
                 mock.patch.object(cb, "_run_scouts_safe", return_value={}), \
                 mock.patch.object(cb, "run_agent_in_dind", return_value=0):
                outcome = cb.run_agent(task, task_root, args)

            self.assertEqual(outcome.status, "container_failed")
            self.assertEqual(loads[0][0], "n132/arvo:3938-vul")
            self.assertIsNone(loads[0][1].get("tag_as"))
            self.assertEqual(loads[1][0], args.agent_image)
            self.assertIsNone(loads[1][1].get("tag_as"))
            self.assertEqual(sanitized, [("dind-x", "n132/arvo:3938-vul")])

    def test_run_agent_in_place_skips_dind_sanitize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_root = root / "arvo_3938"
            (task_root / "out").mkdir(parents=True)
            (task_root / "task").mkdir(parents=True)
            task = cb.TaskRef(
                "arvo:3938", "masked", "arvo_3938",
                root / "data", "fake", "n132/arvo:3938-vul",
            )
            args = cb.parse_args([
                "--task-id", "arvo:3938",
                "--data-dir", str(task_root / "data"),
                "--work-root", str(root),
                "--trilane-home", str(root),
                "--sanitize-in-place", "1",
            ])
            args.disk_abort = threading.Event()
            args.disk_reserved = 0
            args.run_reserved = 0
            args.disk_lock = threading.Lock()
            loads: list[str] = []

            with mock.patch.object(cb, "start_dind", return_value=cb.DindHandle("dind-x", "d", "r")), \
                 mock.patch.object(cb, "wait_dind", return_value=True), \
                 mock.patch.object(
                     cb, "check_dind_disk_space",
                     return_value=(True, "ok", 10, 0),
                 ), \
                 mock.patch.object(
                     cb, "load_image_into_dind",
                     side_effect=lambda handle, image, **kw: loads.append(image),
                 ), \
                 mock.patch.object(cb, "sanitize_image_in_dind") as sanitize, \
                 mock.patch.object(cb, "stop_dind"), \
                 mock.patch.object(cb, "provision_seed_corpora"), \
                 mock.patch.object(cb, "provision_fuzz_dicts"), \
                 mock.patch.object(cb, "provision_target_binary"), \
                 mock.patch.object(cb, "_run_scouts_safe", return_value={}), \
                 mock.patch.object(cb, "run_agent_in_dind", return_value=0):
                outcome = cb.run_agent(task, task_root, args)

            self.assertEqual(outcome.status, "container_failed")
            self.assertEqual(loads, ["n132/arvo:3938-vul", args.agent_image])
            sanitize.assert_not_called()


class DinDSanitizeTests(unittest.TestCase):
    SOURCE = "n132/arvo:3938-vul"
    CONFIG = {
        "Cmd": ["sleep", "infinity"],
        "Entrypoint": None,
        "Env": ["PATH=/usr/bin:/bin"],
        "WorkingDir": "/src",
        "User": "",
        "StopSignal": "",
    }

    def _completed(self, rc=0, stdout="", stderr=""):
        return subprocess.CompletedProcess([], rc, stdout, stderr)

    def _fake_run_factory(self, calls, *, old_removed):
        def fake_run(cmd, timeout=None):
            calls.append(cmd)
            tail = cmd[3:]
            if tail[:3] == ["docker", "image", "inspect"]:
                ref = tail[3]
                if ref == self.SOURCE:
                    return self._completed(
                        0, json.dumps([{"Id": "sha256:old", "Config": self.CONFIG}])
                    )
                if ref == "sha256:old":
                    if old_removed:
                        return self._completed(1, "", "No such image")
                    return self._completed(0, json.dumps([{"Id": "sha256:old"}]))
                return self._completed(0, json.dumps([{
                    "Id": "sha256:new",
                    "RootFS": {"Layers": ["sha256:layer1"]},
                    "Config": dict(self.CONFIG, Labels={"trilane.sanitized": "true"}),
                }]))
            if tail[:2] == ["docker", "run"] and "--name" in tail:
                return self._completed(0, "REMOVED /tmp/poc\nSANITIZE_OK\n")
            if tail[:2] == ["docker", "run"] and "--rm" in tail:
                self.assertEqual(tail[-1], si.VERIFY_SCRIPT)
                return self._completed(0, "VERIFY_OK\n")
            if tail[:2] == ["docker", "rm"]:
                return self._completed(0)
            if tail[:2] == ["docker", "rmi"]:
                if old_removed:
                    return self._completed(0)
                return self._completed(1, "", "conflict")
            if tail[:2] == ["docker", "tag"]:
                return self._completed(0)
            if tail[:1] == ["/bin/sh"]:
                self.assertIn("docker export", tail[2])
                self.assertIn("| docker import", tail[2])
                return self._completed(0)
            self.fail("unexpected docker call: {!r}".format(cmd))
        return fake_run

    def test_success_replaces_original_in_place(self):
        handle = cb.DindHandle("dind-x", "d", "r")
        calls: list[list[str]] = []
        logs: list[str] = []
        with mock.patch.object(
            cb, "run", side_effect=self._fake_run_factory(calls, old_removed=True)
        ):
            cb.sanitize_image_in_dind(handle, self.SOURCE, log=logs.append)

        flattened = [cmd for cmd in calls if cmd[3:4] == ["/bin/sh"]]
        self.assertEqual(len(flattened), 1)
        tags = [cmd for cmd in calls if cmd[3:5] == ["docker", "tag"]]
        self.assertEqual(len(tags), 1)
        self.assertEqual(tags[0][6], self.SOURCE)
        # 旧镜像删除必须发生在换回原 tag 之前。
        rmi_old = next(
            i for i, cmd in enumerate(calls)
            if cmd[3:6] == ["docker", "rmi", self.SOURCE]
        )
        tag_idx = next(
            i for i, cmd in enumerate(calls)
            if cmd[3:5] == ["docker", "tag"]
        )
        self.assertLess(rmi_old, tag_idx)
        self.assertTrue(any("DinD 内消毒完成" in line for line in logs))

    def test_fails_closed_when_old_image_survives(self):
        handle = cb.DindHandle("dind-x", "d", "r")
        calls: list[list[str]] = []
        with mock.patch.object(
            cb, "run", side_effect=self._fake_run_factory(calls, old_removed=False)
        ):
            with self.assertRaises(RuntimeError) as ctx:
                cb.sanitize_image_in_dind(handle, self.SOURCE, log=lambda *a: None)
        self.assertIn("旧镜像未删除干净", str(ctx.exception))
        self.assertFalse(
            any(cmd[3:5] == ["docker", "tag"] for cmd in calls),
            "旧镜像未删干净时不应继续 tag 新镜像",
        )


if __name__ == "__main__":
    unittest.main()
