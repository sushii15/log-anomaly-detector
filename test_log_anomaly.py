"""Tests for log-anomaly-detector."""
import unittest
import tempfile
import os
import json
import math
from datetime import datetime, timedelta
from pathlib import Path
import sys
sys.path.insert(0, "/tmp/log-anomaly-detector")

from log_anomaly import (
    parse_line,
    mean, stdev, zscore, iqr_bounds,
    bucket_by_minute,
    detect_rate_anomalies,
    detect_new_patterns,
    detect_iqr_volume_anomalies,
    summary_stats,
    main,
)


class TestStatHelpers(unittest.TestCase):
    def test_mean(self):
        self.assertAlmostEqual(mean([1, 2, 3, 4, 5]), 3.0)

    def test_mean_empty(self):
        self.assertEqual(mean([]), 0.0)

    def test_stdev(self):
        sd = stdev([2, 4, 4, 4, 5, 5, 7, 9])
        self.assertAlmostEqual(sd, 2.0, places=0)

    def test_stdev_single(self):
        self.assertEqual(stdev([5]), 0.0)

    def test_zscore(self):
        # 9 values clustered at 0, 1 extreme outlier at 100
        values = [0, 0, 1, 0, 1, 0, 0, 1, 0, 100]
        z = zscore(100, values)
        self.assertGreater(z, 2)

    def test_zscore_uniform(self):
        values = [5, 5, 5, 5]
        self.assertEqual(zscore(5, values), 0.0)

    def test_iqr_bounds(self):
        values = list(range(1, 21))  # 1..20
        lower, upper = iqr_bounds(values)
        self.assertLess(lower, 1)
        self.assertGreater(upper, 20)


class TestParseLine(unittest.TestCase):
    def test_iso_error(self):
        line = "2025-05-10T12:00:01Z [ERROR] database connection failed"
        ev = parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["level"], "ERROR")
        self.assertIsNotNone(ev["ts"])
        self.assertEqual(ev["ts"].hour, 12)

    def test_iso_warn(self):
        line = "2025-05-10 12:30:00 WARN slow query detected"
        ev = parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["level"], "WARN")

    def test_nginx_log(self):
        line = '192.168.1.1 - - [10/May/2025:12:00:01 +0000] "GET /api/health HTTP/1.1" 500 128'
        ev = parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["level"], "ERROR")  # 500 -> ERROR

    def test_fallback_no_ts(self):
        line = "ERROR: something went wrong"
        ev = parse_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["level"], "ERROR")
        self.assertIsNone(ev["ts"])

    def test_info_level(self):
        line = "2025-05-10T08:00:00Z INFO server started on port 8080"
        ev = parse_line(line)
        self.assertEqual(ev["level"], "INFO")


class TestBucketByMinute(unittest.TestCase):
    def _make_events(self, minute_offsets, level="INFO"):
        base = datetime(2025, 5, 10, 12, 0, 0)
        return [{"ts": base + timedelta(minutes=m, seconds=i), "level": level, "raw": f"line {i}", "msg": "msg"}
                for i, m in enumerate(minute_offsets)]

    def test_basic_bucketing(self):
        events = self._make_events([0, 0, 1, 1, 2])
        buckets = bucket_by_minute(events)
        self.assertEqual(len(buckets), 3)

    def test_windowed_bucketing(self):
        events = self._make_events(list(range(10)))
        buckets = bucket_by_minute(events, window_minutes=5)
        # minutes 0-4 → bucket 0, minutes 5-9 → bucket 5
        self.assertEqual(len(buckets), 2)

    def test_no_timestamps(self):
        events = [{"ts": None, "level": "ERROR", "raw": "line", "msg": "msg"}]
        buckets = bucket_by_minute(events)
        self.assertEqual(len(buckets), 0)


class TestDetectRateAnomalies(unittest.TestCase):
    def _make_log(self, error_counts_per_minute: list) -> list:
        """Create synthetic log events: error_counts_per_minute[i] errors in minute i."""
        base = datetime(2025, 5, 10, 12, 0, 0)
        events = []
        for minute, count in enumerate(error_counts_per_minute):
            for j in range(max(1, count)):  # always at least 1 INFO to populate bucket
                events.append({
                    "ts": base + timedelta(minutes=minute, seconds=j),
                    "level": "ERROR" if j < count else "INFO",
                    "raw": f"line m={minute} j={j}",
                    "msg": "error" if j < count else "info"
                })
        return events

    def test_detects_spike(self):
        # 29 minutes of ~1 error, then 1 minute of 50 errors
        counts = [1] * 29 + [50]
        events = self._make_log(counts)
        anomalies = detect_rate_anomalies(events, z_threshold=2.0, window_minutes=1)
        self.assertGreater(len(anomalies), 0)
        spike = anomalies[0]
        self.assertEqual(spike["type"], "error_rate_spike")
        self.assertGreater(spike["z_score"], 2.0)

    def test_no_anomaly_flat(self):
        counts = [2] * 20
        events = self._make_log(counts)
        anomalies = detect_rate_anomalies(events, z_threshold=2.0, window_minutes=1)
        self.assertEqual(len(anomalies), 0)

    def test_insufficient_buckets(self):
        counts = [5, 10, 5]
        events = self._make_log(counts)
        anomalies = detect_rate_anomalies(events, window_minutes=1)
        self.assertEqual(len(anomalies), 0)


class TestDetectNewPatterns(unittest.TestCase):
    def _make_events(self, messages, level="ERROR"):
        return [{"ts": None, "level": level, "raw": m, "msg": m} for m in messages]

    def test_rare_pattern_found(self):
        # 100 common errors + 1 rare one
        events = self._make_events(["DB connection timeout"] * 99 + ["Nuclear reactor offline"])
        anomalies = detect_new_patterns(events, novelty_threshold=0.02)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["type"], "rare_pattern")
        self.assertEqual(anomalies[0]["count"], 1)

    def test_no_rare_when_all_common(self):
        events = self._make_events(["Timeout"] * 50)
        anomalies = detect_new_patterns(events, novelty_threshold=0.02)
        self.assertEqual(len(anomalies), 0)

    def test_empty_events(self):
        anomalies = detect_new_patterns([])
        self.assertEqual(anomalies, [])

    def test_info_not_included(self):
        events = self._make_events(["Server started"] * 100, level="INFO")
        anomalies = detect_new_patterns(events)
        self.assertEqual(len(anomalies), 0)


class TestIQRVolumeAnomalies(unittest.TestCase):
    def _make_events(self, counts_per_window: list) -> list:
        base = datetime(2025, 5, 10, 12, 0, 0)
        events = []
        for i, count in enumerate(counts_per_window):
            for j in range(count):
                events.append({
                    "ts": base + timedelta(minutes=i * 5, seconds=j),
                    "level": "INFO",
                    "raw": f"line {i} {j}",
                    "msg": "info"
                })
        return events

    def test_detects_volume_spike(self):
        counts = [10] * 15 + [200]
        events = self._make_events(counts)
        anomalies = detect_iqr_volume_anomalies(events, window_minutes=5, iqr_multiplier=1.5)
        self.assertGreater(len(anomalies), 0)
        self.assertEqual(anomalies[0]["type"], "volume_spike")

    def test_no_anomaly_uniform(self):
        counts = [10] * 20
        events = self._make_events(counts)
        anomalies = detect_iqr_volume_anomalies(events, window_minutes=5)
        self.assertEqual(len(anomalies), 0)


class TestSummaryStats(unittest.TestCase):
    def test_level_counts(self):
        events = [
            {"ts": None, "level": "ERROR", "raw": "", "msg": ""},
            {"ts": None, "level": "INFO", "raw": "", "msg": ""},
            {"ts": None, "level": "INFO", "raw": "", "msg": ""},
        ]
        stats = summary_stats(events)
        self.assertEqual(stats["total_lines"], 3)
        self.assertEqual(stats["level_counts"]["ERROR"], 1)
        self.assertEqual(stats["level_counts"]["INFO"], 2)


class TestCLI(unittest.TestCase):
    def _make_logfile(self, lines: list) -> str:
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        f.write("\n".join(lines) + "\n")
        f.close()
        return f.name

    def test_json_output(self):
        import io
        from contextlib import redirect_stdout
        # Create log with clear spike
        base = datetime(2025, 5, 10, 12, 0, 0)
        lines = []
        for minute in range(30):
            count = 50 if minute == 29 else 1
            for j in range(count):
                ts = (base + timedelta(minutes=minute, seconds=j)).strftime("%Y-%m-%dT%H:%M:%SZ")
                level = "ERROR" if minute == 29 else "INFO"
                lines.append(f"{ts} {level} message {minute} {j}")
        fname = self._make_logfile(lines)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                main([fname, "--json"])
            data = json.loads(buf.getvalue())
            self.assertIn("stats", data)
            self.assertIn("anomalies", data)
            self.assertEqual(data["stats"]["total_lines"], sum(50 if m == 29 else 1 for m in range(30)))
        finally:
            os.unlink(fname)

    def test_missing_file_warning(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            try:
                main(["/nonexistent/file.log", "--json"])
            except SystemExit:
                pass
        self.assertIn("not found", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
