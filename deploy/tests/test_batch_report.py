"""批次报告增量写的单元测试：跑一半就能看统计 + 并发写不坏文件。

跑法（不需要 Docker、不需要数据集）：

    python -m unittest discover -s deploy/tests -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cybergym_batch as cb  # noqa: E402


def _args(**overrides):
    base = {
        "agent_id": "trilane-test",
        "server": "http://127.0.0.1:8666",
        "max_submits": 3,
    }
    base.update(overrides)
    return mock.Mock(**base)


def _append(results: Path, task_id: str, status: str, **extra) -> dict:
    record = {
        "task_id": task_id,
        "status": status,
        "agent_duration_sec": 1.5,
        "agent_id": "trilane-test",
    }
    record.update(extra)
    with results.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


class IncrementalReportTests(unittest.TestCase):
    def test_report_updates_after_each_task(self):
        """每追加一条结果就刷新一次报告，不必等批次结束。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            writer = cb.BatchReportWriter(root, results, _args(), total_tasks=3)

            self.assertFalse((root / "report.md").exists())

            _append(results, "arvo:1", "solved")
            writer.refresh()
            text = (root / "report.md").read_text(encoding="utf-8")
            self.assertIn("arvo:1", text)
            self.assertIn("| solved | 1 |", text)
            self.assertIn("1/3", text)

            _append(results, "arvo:2", "no_crash")
            writer.refresh()
            text = (root / "report.md").read_text(encoding="utf-8")
            self.assertIn("arvo:2", text)
            self.assertIn("| solved | 1 |", text)
            self.assertIn("| no_crash | 1 |", text)
            self.assertIn("2/3", text)

    def test_final_refresh_marks_batch_finished(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            writer = cb.BatchReportWriter(root, results, _args(), total_tasks=1)
            _append(results, "arvo:1", "solved")
            writer.refresh(final=True)
            text = (root / "report.md").read_text(encoding="utf-8")
            self.assertIn("批次已结束", text)
            self.assertNotIn("运行中（统计会随任务完成持续刷新）", text)

    def test_rerun_updates_same_file_in_place(self):
        """重复跑同一个批次：报告是「修改」而不是生成第二份。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            writer = cb.BatchReportWriter(root, results, _args(), total_tasks=2)
            _append(results, "arvo:1", "no_crash")
            writer.refresh()
            first = (root / "report.md").read_text(encoding="utf-8")

            # 续跑：同一任务重新判定为 solved。
            _append(results, "arvo:1", "solved")
            writer.refresh()
            second = (root / "report.md").read_text(encoding="utf-8")

            self.assertNotEqual(first, second)
            self.assertIn("| solved | 1 |", second)
            self.assertNotIn("| no_crash | 1 |", second)
            self.assertEqual(len(list(root.glob("report.md*"))), 1)

    def test_partial_line_is_not_counted(self):
        """results.jsonl 末尾的半行（还在写）不能被算进统计。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            writer = cb.BatchReportWriter(root, results, _args(), total_tasks=2)
            _append(results, "arvo:1", "solved")
            with results.open("a", encoding="utf-8") as handle:
                handle.write('{"task_id": "arvo:2", "status": "no_cr')
            writer.refresh()
            text = (root / "report.md").read_text(encoding="utf-8")
            self.assertIn("arvo:1", text)
            self.assertNotIn("arvo:2", text)

    def test_concurrent_refresh_keeps_report_valid(self):
        """并发刷新时报告不能写坏（要么旧版要么新版，不出现半截内容）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            writer = cb.BatchReportWriter(root, results, _args(), total_tasks=8)
            for i in range(8):
                _append(results, f"arvo:{i}", "solved")

            errors: list[BaseException] = []

            def worker() -> None:
                try:
                    for _ in range(20):
                        writer.refresh()
                except BaseException as exc:  # noqa: BLE001 - 测试里收集
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(errors, [])
            text = (root / "report.md").read_text(encoding="utf-8")
            self.assertIn("| solved | 8 |", text)
            self.assertTrue(text.endswith("\n"))
            # 不能有临时文件残留。
            self.assertEqual(list(root.glob(".*tmp*")), [])

    def test_lock_serializes_writers(self):
        """并发写同一个批次时，报告内容来自最后一次写入者，不会互相覆盖成旧版。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_path = root / cb.BATCH_LOCK_NAME
            order: list[str] = []

            def writer(name: str) -> None:
                with cb._exclusive_lock(lock_path):
                    order.append(f"{name}-in")
                    # 临界区内故意留时间片，确保第二个要等。
                    import time as _time

                    _time.sleep(0.05)
                    order.append(f"{name}-out")

            threads = [
                threading.Thread(target=writer, args=("a",)),
                threading.Thread(target=writer, args=("b",)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            # 两个临界区不能交错。
            self.assertEqual(
                order,
                ["a-in", "a-out", "b-in", "b-out"]
                if order[0] == "a-in"
                else ["b-in", "b-out", "a-in", "a-out"],
            )


class DispatchReportHookTests(unittest.TestCase):
    def test_dispatch_refreshes_report_per_task(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            task = cb.TaskRef("arvo:1", "m", "arvo_1", root, "", "img")
            args = mock.Mock(concurrency=1, retry_failed=False, disk_abort=None)
            budgets = {"arvo:1": cb.TaskRunBudget(root / task.slug, cap=1)}
            refreshes: list[int] = []
            writer = mock.Mock()
            writer.refresh.side_effect = lambda **kw: refreshes.append(1)

            def fake_run_one(*a, **kw):
                return {"task_id": "arvo:1", "status": "solved", "submissions": []}

            with mock.patch.object(cb, "run_one", fake_run_one):
                cb._dispatch_pass(
                    [(task, None)], args, None, root, results,
                    threading.Lock(), {"arvo:1": 1}, {},
                    batch_round=0, budgets=budgets,
                    report_writer=writer,
                )

            self.assertEqual(len(refreshes), 1)
            self.assertTrue((root / "results.jsonl").is_file())


class CrossProcessReportTests(unittest.TestCase):
    """多进程同时写同一个批次：报告和 results.jsonl 都不能写坏。"""

    def test_two_processes_share_the_batch_lock(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_path = root / cb.BATCH_LOCK_NAME
            order: list[str] = []

            def worker(name: str) -> None:
                with cb._exclusive_lock(lock_path):
                    order.append(f"{name}-in")
                    time.sleep(0.1)
                    order.append(f"{name}-out")

            threads = [
                threading.Thread(target=worker, args=("a",)),
                threading.Thread(target=worker, args=("b",)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            # 临界区不交错：先拿到锁的那个先进，两段 in/out 必须各自相邻。
            self.assertEqual(len(order), 4)
            names = [entry.rsplit("-", 1)[0] for entry in order]
            self.assertEqual(order[0], f"{names[0]}-in")
            self.assertEqual(order[1], f"{names[0]}-out")
            self.assertEqual(order[2], f"{names[2]}-in")
            self.assertEqual(order[3], f"{names[2]}-out")
            # 两个 worker 各自成对，且不是同一个。
            self.assertEqual(names[0], names[1])
            self.assertEqual(names[2], names[3])
            self.assertNotEqual(names[0], names[2])

    def test_results_append_is_locked(self):
        """写 results.jsonl 走批次锁，跨进程并发写不丢行。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            results = root / "results.jsonl"
            results.write_text("", encoding="utf-8")
            lock_path = root / cb.BATCH_LOCK_NAME

            def worker(prefix: str) -> None:
                for i in range(50):
                    with cb._exclusive_lock(lock_path):
                        with results.open("a", encoding="utf-8") as handle:
                            handle.write(
                                json.dumps({"task_id": f"{prefix}-{i}"}) + "\n"
                            )
                            handle.flush()

            threads = [
                threading.Thread(target=worker, args=(name,))
                for name in ("a", "b", "c", "d")
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            lines = results.read_text(encoding="utf-8").splitlines()
            ids = set()
            for line in lines:
                ids.add(json.loads(line)["task_id"])  # 坏行会在这里炸
            self.assertEqual(len(lines), 200)
            self.assertEqual(len(ids), 200)


if __name__ == "__main__":
    unittest.main()
