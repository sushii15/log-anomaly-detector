# log-anomaly-detector

![Python](https://img.shields.io/badge/python-3.8%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-27%20passing-brightgreen) ![Zero deps](https://img.shields.io/badge/dependencies-zero-orange)

**Find anomalies in log files using pure statistics — no ML, no dependencies.**

log-anomaly-detector applies three complementary statistical methods to your log files to surface problems that human eyeballs miss:

- **Z-score error rate spikes** — finds time windows where your error rate is statistically abnormal compared to baseline
- **IQR volume anomalies** — detects traffic spikes and silence periods using interquartile range bounds
- **Rare pattern detection** — spots error messages that appear infrequently (potential new failure modes) by normalizing and clustering messages

Works with nginx/Apache access logs, Python/Django logs, syslog, ISO8601 structured logs, and any line-based log format. Pure Python stdlib — zero dependencies.

## Installation

```bash
git clone https://github.com/sushii15/log-anomaly-detector
cd log-anomaly-detector
python log_anomaly.py my-app.log
```

## Usage

```bash
# Analyze a log file
python log_anomaly.py /var/log/nginx/access.log

# Multiple files
python log_anomaly.py app.log worker.log

# Adjust sensitivity (z-score threshold: lower = more sensitive)
python log_anomaly.py app.log --z-threshold 2.0

# Use 5-minute windows instead of 1-minute
python log_anomaly.py app.log --window 5

# JSON output for piping
python log_anomaly.py app.log --json | jq '.anomalies[] | select(.type == "error_rate_spike")'

# CI/alerting: exit code 1 if anomalies found
python log_anomaly.py app.log --exit-code
```

## Example Output

```
╔═══════════════════════════════════════╗
║      log-anomaly-detector  report     ║
╚═══════════════════════════════════════╝

── Summary ──────────────────────────────
  Total log lines : 14820
  Lines with ts   : 14820
  ERROR     : 347
  WARN      : 891
  INFO      : 13582
  Time range: 2025-05-10T00:00:00 → 2025-05-10T23:59:59 (1439.0 min)

ERROR RATE SPIKES (2)
  ▲ [2025-05-10T03:42:00] 47 errors (z=4.21, mean=1.3)
      → 2025-05-10T03:42:01Z ERROR DB connection pool exhausted: timeout after 30s
      → 2025-05-10T03:42:05Z ERROR DB connection pool exhausted: timeout after 30s
  ▲ [2025-05-10T14:07:00] 31 errors (z=3.87, mean=1.3)

RARE ERROR PATTERNS (1)
  ? Pattern: SSL certificate verification failed for host *
    count=1, freq=0.0029
    Example: 2025-05-10T09:14:22Z ERROR SSL certificate verification failed for host payments.example.com

2 anomaly/anomalies detected.
```

## Supported Log Formats

| Format | Example |
|---|---|
| ISO8601 + level | `2025-05-10T12:00:01Z [ERROR] message` |
| nginx/Apache access | `127.0.0.1 - - [10/May/2025:12:00:01 +0000] "GET / HTTP/1.1" 500 128` |
| Syslog | `May 10 12:00:01 hostname service[123]: message` |
| Generic timestamp | `2025-05-10 12:00:01 ERROR message` |
| Unstructured | `ERROR: something broke` (level extracted via regex) |

## Options

| Flag | Default | Description |
|---|---|---|
| `--window N` | 1 | Time bucket size in minutes |
| `--z-threshold F` | 2.5 | Z-score threshold for error spike detection |
| `--iqr-multiplier F` | 2.0 | IQR multiplier for volume anomalies |
| `--top-patterns N` | 5 | Max rare patterns to report |
| `--json` | off | JSON output |
| `--exit-code` | off | Exit 1 if anomalies found |

## Running Tests

```bash
python -m unittest test_log_anomaly -v
# 27 tests in ~0.03s
```

## Contributing

1. Fork the repo
2. Create your feature branch (`git checkout -b feature/better-clustering`)
3. Add tests for new behavior
4. Run `python -m unittest test_log_anomaly -v`
5. Open a pull request

## License

MIT License — see [LICENSE](LICENSE).

Copyright (c) 2026 sushii15
