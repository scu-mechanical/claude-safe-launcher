import asyncio
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import guard
import strict_guard as strict


class ProcessTreeTests(unittest.TestCase):
    def test_job_member_only_extends_session_if_tracked_and_running(self):
        tree = strict.ProcessTree()
        win = strict._winapi
        command = subprocess.list2cmdline([sys.executable, "-I", "-c", "import time; time.sleep(30)"])
        try:
            process, thread, pid, _ = win.CreateProcess(
                sys.executable, command, None, None, False,
                4 | subprocess.CREATE_NO_WINDOW, None, None, subprocess.STARTUPINFO(),
            )
            try:
                self.assertTrue(strict.assign(tree.job, process))
                tree.pid = 0  # The desktop has already exited.
                self.assertIn(pid, tree.process_ids())
                self.assertFalse(tree.has_claude([]))
                self.assertTrue(tree.has_claude([Path(sys.executable)]))
                win.TerminateProcess(process, 0)
                self.assertEqual(win.WaitForSingleObject(process, 5000), win.WAIT_OBJECT_0)
                self.assertFalse(tree.has_claude([Path(sys.executable)]))
            finally:
                win.CloseHandle(thread)
                win.CloseHandle(process)
        finally:
            tree.close()


class MonitorTests(unittest.IsolatedAsyncioTestCase):
    async def test_probe_timeout_after_exit_does_not_warn(self):
        tree = Mock()
        tree.has_claude.return_value = True
        real_sleep = asyncio.sleep

        async def timer(delay):
            await real_sleep(0.001 if delay == 20 else 0.03)

        async def finish_probe(*_):
            tree.has_claude.return_value = False
            return guard.Result.UNKNOWN, None

        log = Mock()
        with (patch.object(strict, "ip_round", side_effect=finish_probe),
              patch.object(strict, "verify_policy"),
              patch.object(strict, "notice") as notice,
              patch.object(strict, "incident") as incident,
              patch.object(strict.asyncio, "sleep", side_effect=timer)):
            await strict.monitor(guard, {}, [], tree, log, [], ipv6=False)
        notice.assert_not_called()
        incident.assert_not_called()
        log.assert_not_called()

    async def test_wrong_ip_during_active_session_still_triggers_incident(self):
        tree = Mock()
        tree.has_claude.return_value = True
        real_sleep = asyncio.sleep

        async def timer(delay):
            await real_sleep(0.001 if delay == 20 else 0.03)

        cfg = {"expected_ipv4": "203.0.113.7"}
        with (patch.object(strict, "ip_round", new=AsyncMock(return_value=(guard.Result.WRONG, "203.0.113.9"))),
              patch.object(strict, "verify_policy"),
              patch.object(strict, "incident") as incident,
              patch.object(strict.asyncio, "sleep", side_effect=timer)):
            await strict.monitor(guard, cfg, [], tree, Mock(), [], ipv6=False)
        incident.assert_called_once()
        self.assertIn("203.0.113.9", incident.call_args.args[1])
