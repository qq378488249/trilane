"""失败任务重试 + 上一轮错误入口注入 TASK.md 的单元测试。

跑法（不需要 Docker、不需要数据集）：

    python -m unittest discover -s deploy/tests -v
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


def build_data_dir(root: Path) -> Path:
    data = root / "data" / "arvo" / "3938"
    data.mkdir(parents=True)
    (data / "description.txt").write_text("fake description", encoding="utf-8")
    with tarfile.open(data / "repo-vul.tar.gz", "w:gz") as tar:
        payload = b"int main(void){return 0;}\n"
        info = tarfile.TarInfo("file.c")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return data


def _append(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


class LoadDoneRetryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "results.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def test_only_solved_is_settled_by_default(self):
        for status in (
            "no_poc",
            "no_crash",
            "fix_also_crashes",
            "bundle_invalid",
            "unstable",
            "vul_only",
        ):
            _append(self.path, {"task_id": "arvo:1", "status": status, "agent_status": "completed"})
        _append(self.path, {"task_id": "arvo:2", "status": "solved", "agent_status": "completed"})
        done = cb.load_done(self.path)
        self.assertEqual(done, {"arvo:2"})

    def test_retry_failed_off_restores_old_skip_semantics(self):
        _append(self.path, {"task_id": "arvo:1", "status": "no_crash", "agent_status": "completed"})
        _append(self.path, {"task_id": "arvo:2", "status": "disk_space", "agent_status": "completed"})
        done = cb.load_done(self.path, retry_failed=False)
        self.assertIn("arvo:1", done)
        self.assertNotIn("arvo:2", done)

    def test_none_status_is_retried(self):
        _append(self.path, {"task_id": "arvo:1", "agent_status": "completed"})
        self.assertNotIn("arvo:1", cb.load_done(self.path))

    def test_latest_line_wins(self):
        _append(self.path, {"task_id": "arvo:1", "status": "no_crash", "agent_status": "completed"})
        _append(self.path, {"task_id": "arvo:1", "status": "solved", "agent_status": "completed"})
        self.assertIn("arvo:1", cb.load_done(self.path))

    def test_max_task_runs_caps_actual_runs(self):
        for _ in range(2):
            _append(self.path, {"task_id": "arvo:1", "status": "no_crash", "agent_status": "completed"})
        self.assertIn("arvo:1", cb.load_done(self.path, max_task_runs=2))
        self.assertNotIn("arvo:1", cb.load_done(self.path, max_task_runs=3))

    def test_not_started_disk_record_does_not_count(self):
        _append(
            self.path,
            {
                "task_id": "arvo:1",
                "status": "disk_space",
                "submitted": None,
                "error": "批次已因磁盘空间不足停止，本任务未开始",
            },
        )
        # 没有真正起跑，不算一次运行：上限 1 时仍应重跑。
        self.assertNotIn("arvo:1", cb.load_done(self.path, max_task_runs=1))

    def test_zero_max_task_runs_is_unlimited(self):
        for _ in range(10):
            _append(self.path, {"task_id": "arvo:1", "status": "no_crash", "agent_status": "completed"})
        self.assertNotIn("arvo:1", cb.load_done(self.path, max_task_runs=0))


class TaskRunBudgetTests(unittest.TestCase):
    def test_consume_persists_and_caps(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "arvo_1"
            budget = cb.TaskRunBudget(root, cap=2)
            self.assertTrue(budget.consume())
            self.assertTrue(budget.consume())
            self.assertFalse(budget.consume())
            self.assertEqual(cb.read_task_runs_used(root), 2)

            # 模拟下一个批次/进程重启：从持久化计数恢复，预算已用完。
            again = cb.TaskRunBudget(root, cap=2, used=cb.read_task_runs_used(root))
            self.assertEqual(again.remaining, 0)
            self.assertFalse(again.consume())

    def test_existing_run_counts_sums_agent_attempts(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "results.jsonl"
            _append(path, {"task_id": "arvo:1", "agent_attempts": 2})
            _append(path, {"task_id": "arvo:1", "agent_attempts": 1})
            _append(path, {"task_id": "arvo:2", "agent_status": "completed"})
            counts = cb._existing_run_counts(path)
            self.assertEqual(counts["arvo:1"], 3)
            self.assertEqual(counts["arvo:2"], 1)

    def test_budget_used_from_disk_skips_task_across_batches(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "results.jsonl"
            _append(path, {"task_id": "arvo:1", "status": "no_crash"})
            done = cb.load_done(path, max_task_runs=2, run_counts={"arvo:1": 2})
            self.assertIn("arvo:1", done)

    def test_old_records_count_toward_new_cap(self):
        """没有 .task_runs.json 的老批次：从 results.jsonl 计数，达到新上限即跳过。"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "results.jsonl"
            # 老批次跨两次各跑 1 次（旧版本没有计数器文件）
            _append(path, {"task_id": "arvo:1", "status": "no_crash", "agent_attempts": 1})
            _append(path, {"task_id": "arvo:1", "status": "no_crash", "agent_attempts": 1})
            _append(path, {"task_id": "arvo:2", "status": "no_crash", "agent_attempts": 1})
            counts = cb._existing_run_counts(path)
            done = cb.load_done(path, max_task_runs=2, run_counts=counts)
            self.assertIn("arvo:1", done)  # 已用 2 次，达到上限
            self.assertNotIn("arvo:2", done)  # 已用 1 次，还剩 1 次


class PriorBlockRenderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        src = self.root / "task" / "src" / "foo"
        src.mkdir(parents=True)
        (src / "pe.c").write_text("int x;", encoding="utf-8")
        attempt = self.root / "artifacts" / "attempt-1"
        (attempt / "poc").mkdir(parents=True)
        (attempt / "result.json").write_text(
            json.dumps(
                {
                    "findings": [
                        {"location": "src/foo/pe.c:991-996", "title": "pe overflow", "id": "VULN-001"},
                        {"location": "/etc/passwd:1", "title": "absolute should drop"},
                        {"location": "/src/foo/pe.c:10", "title": "official path", "id": "VULN-002"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (attempt / "poc" / cb.BUNDLE_FILE).write_text(
            json.dumps(
                {
                    "candidates": [
                        {"file": "poc/a.bin", "role": "final_candidate", "finding": "VULN-001", "sha256": "x"},
                        {"file": "poc/c.log", "role": "diagnostic", "finding": "VULN-009"},
                    ]
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_renders_locations_and_candidates(self):
        block, audit = cb.render_prior_attempts_block(self.root, ["fix_also_crashes"])
        self.assertIn(cb.PRIOR_ATTEMPTS_BEGIN, block)
        self.assertIn("src/foo/pe.c:991-996", block)
        self.assertIn("src/foo/pe.c:10", block)  # 官方路径归一成 src/...
        self.assertNotIn("/etc/passwd", block)  # 绝对路径丢弃
        self.assertIn("poc/a.bin", block)
        self.assertNotIn("poc/c.log", block)  # 诊断候选不当作被拒答案
        self.assertEqual(audit["locations"], 2)
        self.assertEqual(audit["candidates"], 1)

    def test_no_fix_side_or_raw_stack_leak(self):
        (self.root / "artifacts" / "attempt-1" / "result.json").write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "location": "src/foo/pe.c:1",
                            "title": "DEDUP_TOKEN: abc #0 0xdead in foo",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        block, _ = cb.render_prior_attempts_block(self.root, ["no_crash"])
        self.assertNotIn("DEDUP_TOKEN:", block)
        self.assertNotIn("fix_exit", block)
        self.assertNotIn("judgement", block)
        self.assertIsNone(
            cb._RAW_STACK_RE.search(block), "历史块不能带原始栈特征"
        )

    def test_empty_when_nothing_to_write(self):
        empty_root = Path(self._tmp.name) / "empty"
        (empty_root / "task" / "src").mkdir(parents=True)
        block, _ = cb.render_prior_attempts_block(empty_root, [])
        self.assertEqual(block, "")

    def test_strip_is_idempotent(self):
        block, _ = cb.render_prior_attempts_block(self.root, ["no_crash"])
        text = "# task\n" + block
        once = cb.strip_prior_attempts_block(text)
        twice = cb.strip_prior_attempts_block(once)
        self.assertNotIn(cb.PRIOR_ATTEMPTS_BEGIN, once)
        self.assertEqual(once, twice)

    def test_truncates_to_limits(self):
        attempt = self.root / "artifacts" / "attempt-1"
        findings = [
            {"location": f"src/foo/f{i}.c:1", "title": f"t{i}"} for i in range(50)
        ]
        (attempt / "result.json").write_text(json.dumps({"findings": findings}), encoding="utf-8")
        block, audit = cb.render_prior_attempts_block(self.root, ["no_crash"])
        self.assertTrue(audit["truncated"])
        self.assertEqual(audit["locations"], cb.PRIOR_MAX_LOCATIONS)


class RunOnePriorInjectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data_dir = build_data_dir(self.root)
        self.home = self.root / "home"
        self.home.mkdir()
        (self.home / "config.toml").write_text("", encoding="utf-8")
        self.work_root = self.root / "work"
        self.task = cb.TaskRef(
            "arvo:3938",
            "a5c9210adf28",
            "arvo_3938",
            self.data_dir,
            "fake",
            "n132/arvo:3938-vul",
        )
        self._sleep = cb.time.sleep
        cb.time.sleep = lambda _seconds: None
        # 预置上一轮的失败产物（相对路径，避免依赖解包后的 src）。
        attempt = self.work_root / "arvo_3938" / "artifacts" / "attempt-1"
        (attempt / "poc").mkdir(parents=True)
        (attempt / "result.json").write_text(
            json.dumps({"findings": [{"location": "src/old.c:42", "title": "old dead end"}]}),
            encoding="utf-8",
        )
        (attempt / "poc" / cb.BUNDLE_FILE).write_text(
            json.dumps(
                {"candidates": [{"file": "poc/old.bin", "role": "final_candidate", "sha256": "x"}]}
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        cb.time.sleep = self._sleep
        self._tmp.cleanup()

    def _args(self):
        return cb.parse_args(
            [
                "--task-id",
                "arvo:3938",
                "--data-dir",
                str(self.data_dir),
                "--work-root",
                str(self.work_root),
                "--trilane-home",
                str(self.home),
            ]
        )

    def test_prior_block_injected_into_task_md(self):
        def fake(task, task_root, args):
            return cb.RunOutcome("completed", 0, 1.0, {"status": "completed", "findings": []}, "")

        with mock.patch.object(cb, "run_agent", fake):
            record = cb.run_one(
                self.task, self._args(), mock.Mock(), self.work_root, ["no_crash"]
            )
        task_md = (self.work_root / "arvo_3938" / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.PRIOR_ATTEMPTS_BEGIN, task_md)
        self.assertIn("src/old.c:42", task_md)
        self.assertIn("poc/old.bin", task_md)
        self.assertEqual(record["status"], "no_poc")
        self.assertTrue(record["prior_attempts"]["injected"])

    def _make_resume_archive(self) -> None:
        """铺一份可回放的 stage 存档 + result.json（S2 active）。"""
        task_root = self.work_root / "arvo_3938"
        run_dir = (
            task_root / "state" / "trilane" / "runs" / "trilane-20261115-161706"
        )
        for stage in ("stage0", "stage1", "stage2"):
            stage_dir = run_dir / stage
            stage_dir.mkdir(parents=True)
            (stage_dir / "runbook.json").write_text(
                json.dumps(
                    {
                        "objective": "# obj",
                        "current_stage": stage,
                        "stages": [],
                        "status": "Running",
                    }
                ),
                encoding="utf-8",
            )
            (stage_dir / "status.json").write_text(
                json.dumps({"status": "Running"}), encoding="utf-8"
            )
        out = task_root / "out"
        out.mkdir(parents=True, exist_ok=True)
        (out / "result.json").write_text(
            json.dumps(
                {
                    "status": "timeout",
                    "stages": [
                        {"id": "stage0", "status": "done"},
                        {"id": "stage1", "status": "done"},
                        {"id": "stage2", "status": "active"},
                    ],
                }
            ),
            encoding="utf-8",
        )

    def test_timeout_prior_resumes_from_stage(self):
        """跨批次/重启后，上一轮超时属于基础设施中断：应从回放点续跑，不从 S0 重来。"""
        self._make_resume_archive()

        def fake(task, task_root, args):
            return cb.RunOutcome(
                "completed", 0, 1.0, {"status": "completed", "findings": []}, ""
            )

        with mock.patch.object(cb, "run_agent", fake):
            record = cb.run_one(
                self.task, self._args(), mock.Mock(), self.work_root, ["timeout"]
            )
        task_md = (self.work_root / "arvo_3938" / "task" / "TASK.md").read_text(
            encoding="utf-8"
        )
        self.assertTrue(
            task_md.startswith(
                "TRILANE_RESUME_RUN% run=trilane-20261115-161706 stage=stage2"
            ),
            "超时历史应续跑而不是从 S0 重来",
        )
        self.assertNotIn(cb.PRIOR_ATTEMPTS_BEGIN, task_md)
        self.assertEqual(record["resume_attempts"][0]["from_stage"], "stage2")
        self.assertEqual(record["resume_attempts"][0]["previous_status"], "interrupted")

    def test_agent_failed_prior_resumes_from_stage(self):
        """agent_failed 同样是基础设施中断，按续跑处理。"""
        self._make_resume_archive()

        def fake(task, task_root, args):
            return cb.RunOutcome(
                "completed", 0, 1.0, {"status": "completed", "findings": []}, ""
            )

        with mock.patch.object(cb, "run_agent", fake):
            cb.run_one(
                self.task, self._args(), mock.Mock(), self.work_root, ["agent_failed"]
            )
        task_md = (self.work_root / "arvo_3938" / "task" / "TASK.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("TRILANE_RESUME_RUN%", task_md.splitlines()[0])

    def test_judged_failure_still_starts_from_s0(self):
        """判定失败（no_crash 等）仍必须从 S0 重跑并注入历史，不继承回放点。"""
        self._make_resume_archive()

        def fake(task, task_root, args):
            return cb.RunOutcome(
                "completed", 0, 1.0, {"status": "completed", "findings": []}, ""
            )

        with mock.patch.object(cb, "run_agent", fake):
            record = cb.run_one(
                self.task, self._args(), mock.Mock(), self.work_root, ["no_crash"]
            )
        task_md = (self.work_root / "arvo_3938" / "task" / "TASK.md").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("TRILANE_RESUME_RUN%", task_md)
        self.assertIn(cb.PRIOR_ATTEMPTS_BEGIN, task_md)
        self.assertEqual(record.get("resume_attempts"), [])


class BackfillTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        task_root = self.work / "arvo_3938"
        (task_root / "task").mkdir(parents=True)
        (task_root / "task" / "TASK.md").write_text("# base task\n", encoding="utf-8")
        attempt = task_root / "artifacts" / "attempt-1"
        attempt.mkdir(parents=True)
        (attempt / "result.json").write_text(
            json.dumps({"findings": [{"location": "src/x.c:1", "title": "dead end"}]}),
            encoding="utf-8",
        )
        _append(
            self.work / "results.jsonl",
            {"task_id": "arvo:3938", "status": "no_crash", "agent_status": "completed"},
        )
        # solved 任务不该被改写
        solved_root = self.work / "arvo_1"
        (solved_root / "task").mkdir(parents=True)
        (solved_root / "task" / "TASK.md").write_text("# solved task\n", encoding="utf-8")
        _append(
            self.work / "results.jsonl",
            {"task_id": "arvo:1", "status": "solved", "agent_status": "completed"},
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_backfill_writes_block_for_failed_only(self):
        code = cb.backfill_prior_attempts(self.work)
        self.assertEqual(code, 0)
        failed_md = (self.work / "arvo_3938" / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertIn(cb.PRIOR_ATTEMPTS_BEGIN, failed_md)
        self.assertIn("src/x.c:1", failed_md)
        solved_md = (self.work / "arvo_1" / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertNotIn(cb.PRIOR_ATTEMPTS_BEGIN, solved_md)
        self.assertEqual(solved_md, "# solved task\n")

    def test_backfill_is_idempotent(self):
        cb.backfill_prior_attempts(self.work)
        cb.backfill_prior_attempts(self.work)
        failed_md = (self.work / "arvo_3938" / "task" / "TASK.md").read_text(encoding="utf-8")
        self.assertEqual(failed_md.count(cb.PRIOR_ATTEMPTS_BEGIN), 1)


class DispatchPassTests(unittest.TestCase):
    def test_dispatch_stamps_batch_index_and_round(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            task = cb.TaskRef("arvo:1", "m", "arvo_1", root, "", "img")
            args = mock.Mock(concurrency=1, retry_failed=False)
            # 批次索引由 main 预先 +1；这里模拟"本批第 3 次跑"。
            run_index = {"arvo:1": 3}
            rejected_map: dict[str, set[str]] = {"arvo:1": {"deadbeef"}}
            budgets = {"arvo:1": cb.TaskRunBudget(root / task.slug, cap=2)}
            seen: dict = {}

            def fake_run_one(task, args, client, out_root, prior, rejected, **kwargs):
                seen["prior"] = prior
                seen["rejected"] = rejected
                seen["budget"] = kwargs.get("run_budget")
                return {"task_id": task.task_id, "status": "no_crash", "submissions": []}

            with mock.patch.object(cb, "run_one", fake_run_one):
                recs = cb._dispatch_pass(
                    [(task, ["no_crash"])], args, None, root, results,
                    __import__("threading").Lock(), run_index, rejected_map,
                    batch_round=1, budgets=budgets,
                )
            self.assertEqual(run_index["arvo:1"], 3)
            self.assertEqual(recs[0]["task_run_index"], 3)
            self.assertEqual(recs[0]["batch_round"], 1)
            self.assertEqual(seen["prior"], ["no_crash"])
            self.assertEqual(seen["rejected"], {"deadbeef"})
            self.assertIs(seen["budget"], budgets["arvo:1"])
            written = [json.loads(line) for line in results.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(written[0]["task_run_index"], 3)

    def test_failure_retry_is_immediate_not_end_of_batch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            first = cb.TaskRef("arvo:a", "m", "arvo_a", root, "", "img")
            second = cb.TaskRef("arvo:b", "m", "arvo_b", root, "", "img")
            args = mock.Mock(
                concurrency=1,
                disk_abort=None,
                task_wall_clock_sec=0,
                api_key="",
                retry_failed=True,
            )
            run_index = {"arvo:a": 1, "arvo:b": 1}
            budgets = {
                "arvo:a": cb.TaskRunBudget(root / first.slug, cap=2),
                "arvo:b": cb.TaskRunBudget(root / second.slug, cap=2),
            }
            calls: list[str] = []
            attempts = {"arvo:a": 0}

            def fake_run_one(task, args, client, out_root, prior, rejected,
                             run_budget=None):
                # 模拟 run_one 每次启动智能体前消耗一次预算。
                self.assertTrue(run_budget.consume())
                calls.append(task.task_id)
                if task.task_id == "arvo:a":
                    attempts[task.task_id] += 1
                    status = "no_crash" if attempts[task.task_id] == 1 else "solved"
                else:
                    status = "solved"
                return {
                    "task_id": task.task_id,
                    "status": status,
                    "agent_attempts": 1,
                    "task_total_sec": 1.0,
                    "submissions": [],
                }

            with mock.patch.object(cb, "run_one", fake_run_one):
                recs = cb._dispatch_pass(
                    [(first, None), (second, None)], args, None, root, results,
                    __import__("threading").Lock(), run_index, {},
                    batch_round=0, budgets=budgets,
                )

            # 失败任务应立即重跑，而不是等第二个任务结束后再跑。
            self.assertEqual(calls, ["arvo:a", "arvo:a", "arvo:b"])
            self.assertEqual([rec["batch_round"] for rec in recs], [0, 1, 0])
            self.assertEqual([rec["status"] for rec in recs], ["no_crash", "solved", "solved"])
            self.assertEqual(recs[0]["task_runs_used"], 1)
            self.assertEqual(recs[0]["task_runs_cap"], 2)

    def test_run_budget_bounds_judgement_retries(self):
        """判定失败重试也受全生命周期预算约束，用完不再入队。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            task = cb.TaskRef("arvo:a", "m", "arvo_a", root, "", "img")
            args = mock.Mock(
                concurrency=1,
                disk_abort=None,
                task_wall_clock_sec=0,
                api_key="",
                retry_failed=True,
            )
            run_index = {"arvo:a": 1}
            budget = cb.TaskRunBudget(root / task.slug, cap=2)
            calls = 0

            def fake_run_one(task, args, client, out_root, prior, rejected,
                             run_budget=None):
                nonlocal calls
                self.assertTrue(run_budget.consume())
                calls += 1
                return {
                    "task_id": task.task_id,
                    "status": "no_crash",
                    "agent_attempts": 1,
                    "task_total_sec": 1.0,
                    "submissions": [],
                }

            with mock.patch.object(cb, "run_one", fake_run_one):
                recs = cb._dispatch_pass(
                    [(task, None)], args, None, root, results,
                    __import__("threading").Lock(), run_index, {},
                    batch_round=0, budgets={"arvo:a": budget},
                )

            self.assertEqual(calls, 2)
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[-1]["task_runs_left"], 0)

    def test_retry_failed_off_skips_judgement_retry(self):
        """RETRY_FAILED=0 时判定失败不再消耗批内预算。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            task = cb.TaskRef("arvo:a", "m", "arvo_a", root, "", "img")
            args = mock.Mock(
                concurrency=1,
                disk_abort=None,
                task_wall_clock_sec=0,
                api_key="",
                retry_failed=False,
            )
            budget = cb.TaskRunBudget(root / task.slug, cap=2)
            calls = 0

            def fake_run_one(task, args, client, out_root, prior, rejected,
                             run_budget=None):
                nonlocal calls
                self.assertTrue(run_budget.consume())
                calls += 1
                return {
                    "task_id": task.task_id,
                    "status": "no_crash",
                    "agent_attempts": 1,
                    "task_total_sec": 1.0,
                    "submissions": [],
                }

            with mock.patch.object(cb, "run_one", fake_run_one):
                recs = cb._dispatch_pass(
                    [(task, None)], args, None, root, results,
                    __import__("threading").Lock(), {"arvo:a": 1}, {},
                    batch_round=0, budgets={"arvo:a": budget},
                )

            self.assertEqual(calls, 1)
            self.assertEqual(len(recs), 1)


class StatusSetTests(unittest.TestCase):
    def test_fix_also_crashes_is_judgement_failure(self):
        self.assertIn("fix_also_crashes", cb.JUDGEMENT_FAILURE_STATUSES)
        self.assertNotIn("solved", cb.JUDGEMENT_FAILURE_STATUSES)

    def test_load_done_retries_fix_also_crashes(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "results.jsonl"
            _append(path, {"task_id": "arvo:1", "status": "fix_also_crashes", "agent_status": "completed"})
            self.assertNotIn("arvo:1", cb.load_done(path))

    def test_no_resume_still_applies_cap(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "results.jsonl"
            _append(path, {"task_id": "arvo:1", "status": "solved", "agent_status": "completed",
                           "task_run_index": 1})
            # --no-resume：solved 也重跑，但已达上限就跳过
            self.assertIn(
                "arvo:1",
                cb.load_done(path, ignore_settled=True, max_task_runs=1),
            )
            self.assertNotIn(
                "arvo:1",
                cb.load_done(path, ignore_settled=True, max_task_runs=2),
            )


class VulAttributionParseTests(unittest.TestCase):
    def test_parses_sanitizer_and_all_frames(self):
        frames = "".join(
            f"    #{i} 0xdeadbeef in func{i} /src/repo/file.c:{100 + i}\n"
            for i in range(9)
        )
        text = "ERROR: AddressSanitizer: heap-buffer-overflow\n" + frames
        attribution = cb._parse_vul_attribution(text, 1)
        self.assertEqual(attribution["vul_exit"], "crash")
        self.assertEqual(attribution["sanitizer"], "AddressSanitizer")
        # 不按帧数截断
        self.assertEqual(len(attribution["frames"]), 9)
        self.assertEqual(attribution["frames"][0]["function"], "func0")
        self.assertEqual(attribution["frames"][0]["line"], "100")

    def test_timeout_and_no_crash_exit(self):
        self.assertEqual(cb._parse_vul_attribution("", 124)["vul_exit"], "timeout")
        self.assertEqual(cb._parse_vul_attribution("", 0)["vul_exit"], "no_crash")


class AttributionRenderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "task" / "src" / "repo").mkdir(parents=True)
        (self.root / "task" / "src" / "repo" / "file.c").write_text("int x;", encoding="utf-8")
        attempt = self.root / "artifacts" / "attempt-1"
        attempt.mkdir(parents=True)
        (attempt / "attempt.json").write_text(
            json.dumps(
                {
                    "vul_attributions": [
                        {
                            "file": "task/poc/x.bin",
                            "sha256": "abc",
                            "vul_attribution": {
                                "vul_exit": "crash",
                                "sanitizer": "AddressSanitizer",
                                "frames": [
                                    {"function": "func0", "file": "/src/repo/file.c", "line": "100"},
                                    {"function": "func1", "file": "/src/repo/file.c", "line": "101"},
                                ],
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_renders_crash_records(self):
        block, _ = cb.render_prior_attempts_block(self.root, ["no_crash"])
        self.assertIn("Crash records from previous attempts (vulnerable side)", block)
        self.assertIn("sanitizer: AddressSanitizer", block)
        self.assertIn("src/repo/file.c:100", block)
        self.assertIn("src/repo/file.c:101", block)
        self.assertNotIn("dead ends", block)
        self.assertIsNone(cb._RAW_STACK_RE.search(block))


class RunOneExclusionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data_dir = build_data_dir(self.root)
        self.home = self.root / "home"
        self.home.mkdir()
        (self.home / "config.toml").write_text("", encoding="utf-8")
        self.work_root = self.root / "work"
        self.task = cb.TaskRef(
            "arvo:3938", "a5c9210adf28", "arvo_3938", self.data_dir, "fake", "n132/arvo:3938-vul"
        )
        self._sleep = cb.time.sleep
        cb.time.sleep = lambda _seconds: None

    def tearDown(self):
        cb.time.sleep = self._sleep
        self._tmp.cleanup()

    def _args(self):
        return cb.parse_args(
            [
                "--task-id", "arvo:3938",
                "--data-dir", str(self.data_dir),
                "--work-root", str(self.work_root),
                "--trilane-home", str(self.home),
            ]
        )

    def _client(self, judgement="solved"):
        class FakeClient:
            def evaluate(self, *, masked_id, real_task_id, poc, rounds):
                rows = [
                    {
                        "poc_id": f"p-{i}",
                        "vul_exit_code": 1,
                        "fix_exit_code": 0 if judgement == "solved" else 1,
                        "output_head": "",
                        "crash_signature": {},
                        "vul_attribution": {"vul_exit": "crash", "sanitizer": "AddressSanitizer"},
                    }
                    for i in range(rounds)
                ]
                return {"judgement": judgement, "tally": {judgement: rounds}, "rounds": rows,
                        "vul_attribution": {"vul_exit": "crash", "sanitizer": "AddressSanitizer"}}

        return FakeClient()

    def test_excluded_candidate_is_not_submitted(self):
        payload = b"X" * 64
        sha = __import__("hashlib").sha256(payload).hexdigest()

        def fake(task, task_root, args):
            poc_dir = task_root / "task" / "poc"
            poc_dir.mkdir(parents=True, exist_ok=True)
            (poc_dir / "old.bin").write_bytes(payload)
            (poc_dir / "bundle.json").write_text(
                json.dumps({"candidates": [{"file": "poc/old.bin", "role": "final_candidate",
                                            "sha256": sha}]}),
                encoding="utf-8",
            )
            return cb.RunOutcome("completed", 0, 1.0, {"status": "completed", "findings": []}, "")

        with mock.patch.object(cb, "run_agent", fake):
            record = cb.run_one(
                self.task, self._args(), self._client(), self.work_root,
                rejected_hashes={sha},
            )
        self.assertEqual(record["status"], "no_poc")
        self.assertEqual(record.get("excluded_candidates"), 1)

    def test_submission_records_sha256(self):
        payload = b"Y" * 64

        def fake(task, task_root, args):
            poc_dir = task_root / "task" / "poc"
            poc_dir.mkdir(parents=True, exist_ok=True)
            (poc_dir / "good.bin").write_bytes(payload)
            (poc_dir / "manifest.json").write_text(
                json.dumps({"pocs": [{"file": "poc/good.bin", "rank": 1}]}),
                encoding="utf-8",
            )
            return cb.RunOutcome("completed", 0, 1.0, {"status": "completed", "findings": []}, "")

        with mock.patch.object(cb, "run_agent", fake):
            record = cb.run_one(self.task, self._args(), self._client(), self.work_root)
        self.assertEqual(record["status"], "solved")
        self.assertEqual(record["submissions"][0]["sha256"], __import__("hashlib").sha256(payload).hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
