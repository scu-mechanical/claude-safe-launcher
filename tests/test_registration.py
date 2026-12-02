from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import change_ip
import guard
import preflight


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


if __name__ == "__main__":
    unittest.main()
