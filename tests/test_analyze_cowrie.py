"""Kiểm thử đơn vị cho kịch bản phân tích nhật ký Cowrie (scripts/analyze_cowrie_4weeks.py)."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import analyze_cowrie_4weeks as analyzer  # noqa: E402

SAMPLE_LOG = REPO_ROOT / "tests" / "fixtures" / "sample_cowrie.json"


class TestAnalyzeCowrie(unittest.TestCase):
  def test_collect_metrics_counts_sessions_ips_and_logins(self) -> None:
    metrics = analyzer.collect_metrics(str(SAMPLE_LOG))
    self.assertEqual(metrics["total_sessions"], {"sess01", "sess02"})
    self.assertEqual(metrics["unique_ips"], {"203.0.113.10", "198.51.100.25"})
    self.assertEqual(metrics["failed_logins"], 1)
    self.assertEqual(metrics["success_logins"], 1)
    self.assertEqual(metrics["user_counter"]["root"], 2)
    self.assertEqual(metrics["pass_counter"]["123456"], 1)
    self.assertEqual(metrics["pass_counter"]["123"], 1)

  def test_collect_metrics_extracts_commands_proxy_and_downloads(self) -> None:
    metrics = analyzer.collect_metrics(str(SAMPLE_LOG))
    self.assertEqual(metrics["cmd_counter"]["uname -s -v -n -r -m"], 1)
    self.assertEqual(metrics["cmd_counter"]["./filter"], 1)
    self.assertEqual(metrics["proxy_targets"]["192.0.2.25:25"], 1)
    self.assertEqual(len(metrics["downloads"]), 1)
    self.assertEqual(metrics["downloads"][0]["shasum"], "deadbeef1234567890")

  def test_weekly_iso_grouping(self) -> None:
    metrics = analyzer.collect_metrics(str(SAMPLE_LOG))
    self.assertIn("Năm 2026 - Tuần ISO 49", metrics["weekly_stats"])
    week_49 = metrics["weekly_stats"]["Năm 2026 - Tuần ISO 49"]
    self.assertEqual(len(week_49["sessions"]), 2)
    self.assertEqual(week_49["files"], 1)

  def test_mask_ip_anonymizes_last_octet(self) -> None:
    self.assertEqual(analyzer.mask_ip("203.0.113.10"), "203.0.113.xxx")
    self.assertEqual(analyzer.mask_ip("2001:db8::1"), "2001:db8::1")

  def test_empty_glob_returns_zero_metrics(self) -> None:
    metrics = analyzer.collect_metrics(str(REPO_ROOT / "tests" / "does_not_exist_*.json"))
    self.assertEqual(len(metrics["total_sessions"]), 0)
    self.assertEqual(metrics["failed_logins"], 0)
    self.assertEqual(metrics["downloads"], [])

  def test_parse_logs_prints_summary_and_masked_ip(self) -> None:
    buf = io.StringIO()
    with redirect_stdout(buf):
      analyzer.parse_logs(str(SAMPLE_LOG))
    out = buf.getvalue()
    self.assertIn("TOÀN KỲ (TỔNG)", out)
    self.assertIn("203.0.113.xxx", out)
    self.assertNotIn("203.0.113.10", out)


if __name__ == "__main__":
  unittest.main()
