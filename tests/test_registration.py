import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import change_ip
import guard
import preflight
import start_window
import strict_guard


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = root / "binConfigs" / "config.json"
        self.profile.parent.mkdir()
        self.profile.write_text('{"outbounds":[{"protocol":"http","settings":{}}]}', encoding="utf-8")
        for name in preflight.ASSET_NAMES:
            asset = root / "bin" / name
            asset.parent.mkdir(parents=True, exist_ok=True)
            asset.write_bytes(b"disposable asset fixture")
        self.state = root / "state"
        self.enterContext(patch.object(change_ip, "HERE", self.state))
        self.enterContext(patch.object(guard, "HERE", self.state))

    def test_first_run_is_local_and_uses_observed_configuration(self):
        with patch.object(guard, "serve", new=AsyncMock(return_value=0)):
            change_ip.register("1.1.1.1", 10809, self.profile)
        cfg = guard.settings()
        self.assertEqual(cfg["upstream_port"], 10809)
        self.assertEqual(cfg["xray_config"], str(self.profile))
        preflight.check_baseline(cfg)
        self.profile.write_text("{}", encoding="utf-8")
        self.assertFalse(guard.config_matches(cfg))

    def test_failed_recheck_preserves_saved_configuration(self):
        with patch.object(guard, "serve", new=AsyncMock(return_value=0)):
            change_ip.register("1.1.1.1", 10808, self.profile)
        config = self.state / "config.json"
        before = config.read_bytes()
        with patch.object(guard, "serve", new=AsyncMock(return_value=1)):
            with self.assertRaises(RuntimeError):
                change_ip.register("8.8.8.8", 10909, self.profile)
        self.assertEqual(config.read_bytes(), before)

    def test_proxy_core_hash_detects_changes(self):
        baseline = preflight.capture_baseline(self.profile)
        asset = self.profile.parents[1] / "bin" / preflight.ASSET_NAMES[-1]
        asset.write_bytes(b"different content")
        with self.assertRaises(preflight.CheckFailed):
            preflight.check_baseline(baseline)

    def test_same_ipv4_can_revalidate_a_changed_chain(self):
        with patch.object(guard, "serve", new=AsyncMock(return_value=0)):
            change_ip.register("1.1.1.1", 10808, self.profile)
        previous = guard.settings()
        self.profile.write_text(
            '{"outbounds":[{"protocol":"http","settings":{},"proxySettings":{"tag":"new-front"}}]}',
            encoding="utf-8",
        )
        self.assertFalse(guard.config_matches(previous))
        with patch.object(guard, "serve", new=AsyncMock(return_value=0)) as verify:
            change_ip.register("1.1.1.1", 10808, self.profile)
        current = guard.settings()
        self.assertEqual((current["expected_ipv4"], current["upstream_port"]), ("1.1.1.1", 10808))
        self.assertNotEqual(current["xray_sha256"], previous["xray_sha256"])
        verify.assert_awaited_once_with(current, None, True)
        preflight.check_baseline(current)


class FailureMessageTests(unittest.TestCase):
    def test_config_change_is_reported_separately_from_wrong_ip(self):
        cfg = {"upstream_port": 10808}
        for reason, stage in ((guard.Result.CONFIG.value, "FAIL:配置"),
                              (guard.Result.WRONG.value, "FAIL:IPv4")):
            with (self.subTest(stage=stage),
                  patch.object(strict_guard, "verify_policy"),
                  patch.object(guard, "check_exit", return_value=(False, reason)),
                  patch.object(guard, "report") as report):
                self.assertIsNone(asyncio.run(strict_guard.run_preflight(guard, cfg, [], ())))
                report.assert_called_with(stage, reason)

    def test_worker_exit_keeps_the_specific_configuration_message(self):
        window = Mock(phase="checking", view="launch", labels={}, pending_check=False)
        start_window.Window.apply(window, "FAIL:配置", guard.Result.CONFIG.value)
        start_window.Window.apply(window, "END", "检查进程退出，代码 1。")
        window.detail.configure.assert_called_once_with(
            text=guard.Result.CONFIG.value, foreground=start_window.BAD,
        )


if __name__ == "__main__":
    unittest.main()
