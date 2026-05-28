#!/usr/bin/env python3
"""
log-anomaly-detector: Statistical anomaly detection for log files.
Uses z-score and IQR methods to find error rate spikes, new error patterns,
and timing anomalies. Pure Python stdlib — no dependencies.
"""

import re
import sys
import math
import json
import argparse
import collections
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any


# ─── Log line parsers ──────────────────────────────────────────────────────────

# Common log formats (most specific first)
_PATTERNS = [
    # nginx/apache combined: 127.0.0.1 - - [10/May/2025:12:00:01 +0000] "GET / HTTP/1.1" 200 512
    re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3})'
    ),
    # ISO8601 with level: 2025-05-10T12:00:01.123Z [ERROR] some message
    re.compile(
        r'(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+'
        r'(?:\[)?(?P<level>DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|CRITICAL)(?:\])?\s+'
        r'(?P<msg>.+)',
        re.IGNORECASE
    ),
    # Syslog: May 10 12:00:01 hostname service[pid]: message
    re.compile(
        r'(?P<ts>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+:\s+(?P<msg>.+)'
    ),
    # Generic timestamp + message: 2025-05-10 12:00:01 some message
    re.compile(
        r'(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+(?P<msg>.+)'
    ),
]

_TS_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
    "%b %d %H:%M:%S",
    "%b  %d %H:%M:%S",
]

_LEVEL_RE = re.compile(r'\b(DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|CRITICAL)\b', re.IGNORECASE)
_ERROR_LEVELS = {"error", "fatal", "critical"}


def _parse_ts(ts_str: str) -> Optional[datetime]:
    ts_str = ts_str.strip().rstrip('Z').replace(',', '.').replace('+00:00', '')
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt
        except ValueError:
            continue
    return None


def parse_line(line: str) -> Optional[Dict[str, Any]]:
    line = line.rstrip()
    for pat in _PATTERNS:
        m = pat.match(line)
        if m:
            d = m.groupdict()
            ts = _parse_ts(d.get("ts", ""))
            level_raw = d.get("level", "")
            status = d.get("status")
            if status:
                code_num = int(status)
                level = "ERROR" if code_num >= 500 else ("WARN" if code_num >= 400 else "INFO")
            elif level_raw:
                level = level_raw.upper().replace("WARNING", "WARN")
            else:
                lm = _LEVEL_RE.search(line)
                level = lm.group(1).upper().replace("WARNING", "WARN") if lm else "INFO"
            return {"ts": ts, "level": level, "raw": line, "msg": d.get("msg", line)}
    # Fallback: try to extract level from any line
    lm = _LEVEL_RE.search(line)
    level = lm.group(1).upper().replace("WARNING", "WARN") if lm else "INFO"
    return {"ts": None, "level": level, "raw": line, "msg": line}


# ─── Statistics helpers ────────────────────────────────────────────────────────

def mean(values: List[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def stdev(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    m = mean(values)
    variance = sum((x - m) ** 2 for x in values) / (len(values) - 1)
    return math.sqrt(variance)


def zscore(value: float, values: List[float]) -> float:
    sd = stdev(values)
    if sd == 0:
        return 0.0
    return (value - mean(values)) / sd


def iqr_bounds(values: List[float], multiplier: float = 1.5) -> Tuple[float, float]:
    """Return (lower, upper) IQR-based anomaly bounds."""
    sorted_v = sorted(values)
    n = len(sorted_v)
    q1 = sorted_v[n // 4]
    q3 = sorted_v[(3 * n) // 4]
    iqr = q3 - q1
    return q1 - multiplier * iqr, q3 + multiplier * iqr


# ─── Core analysis ────────────────────────────────────────────────────────────

def bucket_by_minute(events: List[Dict], window_minutes: int = 1) -> Dict[datetime, List[Dict]]:
    buckets: Dict[datetime, List[Dict]] = collections.defaultdict(list)
    for ev in events:
        ts = ev.get("ts")
        if ts:
            key = ts.replace(second=0, microsecond=0)
            if window_minutes > 1:
                key = key.replace(minute=(key.minute // window_minutes) * window_minutes)
            buckets[key].append(ev)
    return buckets


def detect_rate_anomalies(
    events: List[Dict],
    z_threshold: float = 2.5,
    window_minutes: int = 1,
) -> List[Dict]:
    """Detect time windows with anomalously high error rates using z-score."""
    anomalies = []
    buckets = bucket_by_minute(events, window_minutes)
    if len(buckets) < 5:
        return []

    sorted_keys = sorted(buckets.keys())
    counts = []
    for k in sorted_keys:
        bucket = buckets[k]
        errors = sum(1 for e in bucket if e["level"] in ("ERROR", "FATAL", "CRITICAL"))
        counts.append(errors)

    if not any(counts):
        return []

    for i, key in enumerate(sorted_keys):
        z = zscore(counts[i], counts)
        if z > z_threshold and counts[i] > 0:
            bucket = buckets[key]
            errors = [e for e in bucket if e["level"] in ("ERROR", "FATAL", "CRITICAL")]
            anomalies.append({
                "type": "error_rate_spike",
                "window": key.isoformat(),
                "window_minutes": window_minutes,
                "error_count": counts[i],
                "window_mean": round(mean(counts), 2),
                "z_score": round(z, 2),
                "examples": [e["raw"][:120] for e in errors[:3]],
            })
    return anomalies


def detect_new_patterns(
    events: List[Dict],
    top_n: int = 5,
    novelty_threshold: float = 0.02,
) -> List[Dict]:
    """Detect error message patterns that appear rarely — potential new failure modes."""
    # Normalize messages: strip numbers, UUIDs, IPs, paths
    _normalize = re.compile(
        r'\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|'
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\d+)\b|'
        r'/[\w/.-]+',
        re.IGNORECASE
    )

    error_events = [e for e in events if e["level"] in ("ERROR", "FATAL", "CRITICAL", "WARN")]
    if not error_events:
        return []

    pattern_counts: Dict[str, int] = collections.Counter()
    pattern_examples: Dict[str, str] = {}
    for ev in error_events:
        normalized = _normalize.sub("*", ev.get("msg", ev["raw"]))
        normalized = re.sub(r'\s+', ' ', normalized).strip()[:80]
        pattern_counts[normalized] += 1
        if normalized not in pattern_examples:
            pattern_examples[normalized] = ev["raw"][:120]

    total = len(error_events)
    rare = []
    for pattern, count in pattern_counts.items():
        freq = count / total
        if freq <= novelty_threshold and count >= 1:
            rare.append({
                "type": "rare_pattern",
                "pattern": pattern,
                "count": count,
                "frequency": round(freq, 4),
                "example": pattern_examples[pattern],
            })

    # Sort by least frequent first, take top_n
    rare.sort(key=lambda x: x["frequency"])
    return rare[:top_n]


def detect_iqr_volume_anomalies(
    events: List[Dict],
    window_minutes: int = 5,
    iqr_multiplier: float = 2.0,
) -> List[Dict]:
    """Detect total volume anomalies (any log level) using IQR method."""
    anomalies = []
    buckets = bucket_by_minute(events, window_minutes)
    if len(buckets) < 8:
        return []

    sorted_keys = sorted(buckets.keys())
    counts = [len(buckets[k]) for k in sorted_keys]
    lower, upper = iqr_bounds(counts, iqr_multiplier)

    for i, key in enumerate(sorted_keys):
        if counts[i] > upper and counts[i] > 0:
            anomalies.append({
                "type": "volume_spike",
                "window": key.isoformat(),
                "window_minutes": window_minutes,
                "log_count": counts[i],
                "iqr_upper": round(upper, 1),
                "excess": round(counts[i] - upper, 1),
            })
        elif counts[i] < lower and lower > 0:
            anomalies.append({
                "type": "volume_drop",
                "window": key.isoformat(),
                "window_minutes": window_minutes,
                "log_count": counts[i],
                "iqr_lower": round(lower, 1),
            })
    return anomalies


def summary_stats(events: List[Dict]) -> Dict:
    total = len(events)
    level_counts: Dict[str, int] = collections.Counter(e["level"] for e in events)
    timed = [e for e in events if e["ts"]]
    time_range = None
    if timed:
        times = sorted(e["ts"] for e in timed)
        time_range = {"start": times[0].isoformat(), "end": times[-1].isoformat(),
                      "duration_minutes": round((times[-1] - times[0]).total_seconds() / 60, 1)}
    return {
        "total_lines": total,
        "timed_lines": len(timed),
        "level_counts": dict(level_counts),
        "time_range": time_range,
    }


# ─── Report formatters ────────────────────────────────────────────────────────

def format_text(anomalies: List[Dict], stats: Dict, use_color: bool = True) -> str:
    R = "\033[91m" if use_color else ""
    Y = "\033[93m" if use_color else ""
    G = "\033[92m" if use_color else ""
    C = "\033[96m" if use_color else ""
    B = "\033[1m" if use_color else ""
    D = "\033[2m" if use_color else ""
    X = "\033[0m" if use_color else ""

    lines = [
        "",
        f"{B}╔═══════════════════════════════════════╗{X}",
        f"{B}║      log-anomaly-detector  report     ║{X}",
        f"{B}╚═══════════════════════════════════════╝{X}",
        "",
        f"{C}── Summary ──────────────────────────────{X}",
        f"  Total log lines : {stats['total_lines']}",
        f"  Lines with ts   : {stats['timed_lines']}",
    ]
    lc = stats.get("level_counts", {})
    for level, count in sorted(lc.items(), key=lambda x: -x[1]):
        col = R if level in ("ERROR", "FATAL", "CRITICAL") else (Y if level == "WARN" else D)
        lines.append(f"  {col}{level:<10}{X}: {count}")
    if stats.get("time_range"):
        tr = stats["time_range"]
        lines.append(f"  Time range      : {tr['start']} → {tr['end']} ({tr['duration_minutes']} min)")
    lines.append("")

    if not anomalies:
        lines.append(f"{G}No anomalies detected.{X}")
        lines.append("")
        return "\n".join(lines)

    # Group by type
    by_type: Dict[str, List] = collections.defaultdict(list)
    for a in anomalies:
        by_type[a["type"]].append(a)

    if by_type.get("error_rate_spike"):
        lines.append(f"{R}{B}ERROR RATE SPIKES ({len(by_type['error_rate_spike'])}){X}")
        for a in by_type["error_rate_spike"]:
            lines.append(f"{R}  ▲ [{a['window']}] {a['error_count']} errors "
                         f"(z={a['z_score']}, mean={a['window_mean']}){X}")
            for ex in a.get("examples", []):
                lines.append(f"{D}      → {ex[:100]}{X}")
        lines.append("")

    if by_type.get("volume_spike"):
        lines.append(f"{Y}{B}VOLUME SPIKES ({len(by_type['volume_spike'])}){X}")
        for a in by_type["volume_spike"]:
            lines.append(f"{Y}  ▲ [{a['window']}] {a['log_count']} lines "
                         f"(IQR upper={a['iqr_upper']}, excess={a['excess']}){X}")
        lines.append("")

    if by_type.get("volume_drop"):
        lines.append(f"{Y}{B}VOLUME DROPS ({len(by_type['volume_drop'])}){X}")
        for a in by_type["volume_drop"]:
            lines.append(f"{Y}  ▼ [{a['window']}] only {a['log_count']} lines "
                         f"(IQR lower={a['iqr_lower']}){X}")
        lines.append("")

    if by_type.get("rare_pattern"):
        lines.append(f"{C}{B}RARE ERROR PATTERNS ({len(by_type['rare_pattern'])}){X}")
        for a in by_type["rare_pattern"]:
            lines.append(f"{C}  ? Pattern: {a['pattern'][:70]}{X}")
            lines.append(f"{D}    count={a['count']}, freq={a['frequency']:.4f}")
            lines.append(f"    Example: {a['example'][:100]}{X}")
        lines.append("")

    total_issues = len(anomalies)
    lines.append(f"{R if total_issues > 5 else Y}{B}{total_issues} anomaly/anomalies detected.{X}")
    lines.append("")
    return "\n".join(lines)


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="log-anomaly-detector",
        description="Statistical anomaly detection for log files (z-score + IQR). Zero dependencies."
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="Log file(s) to analyze")
    parser.add_argument("--window", type=int, default=1, metavar="MINUTES",
                        help="Time window in minutes for rate analysis (default: 1)")
    parser.add_argument("--z-threshold", type=float, default=2.5, metavar="Z",
                        help="Z-score threshold for error rate spikes (default: 2.5)")
    parser.add_argument("--iqr-multiplier", type=float, default=2.0, metavar="M",
                        help="IQR multiplier for volume anomalies (default: 2.0)")
    parser.add_argument("--top-patterns", type=int, default=5, metavar="N",
                        help="Max rare patterns to report (default: 5)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--exit-code", action="store_true",
                        help="Exit with code 1 if anomalies are found")
    args = parser.parse_args(argv)

    all_events: List[Dict] = []
    for filepath in args.files:
        p = Path(filepath)
        if not p.exists():
            print(f"Warning: file not found: {filepath}", file=sys.stderr)
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip():
                    ev = parse_line(line)
                    if ev:
                        all_events.append(ev)
        except Exception as e:
            print(f"Warning: could not read {filepath}: {e}", file=sys.stderr)

    if not all_events:
        print("No log events parsed.", file=sys.stderr)
        sys.exit(2)

    stats = summary_stats(all_events)
    anomalies = []
    anomalies += detect_rate_anomalies(all_events, args.z_threshold, args.window)
    anomalies += detect_iqr_volume_anomalies(all_events, max(args.window, 5), args.iqr_multiplier)
    anomalies += detect_new_patterns(all_events, args.top_patterns)

    use_color = not args.no_color and sys.stdout.isatty()

    if args.json:
        print(json.dumps({"stats": stats, "anomalies": anomalies}, indent=2, default=str))
    else:
        print(format_text(anomalies, stats, use_color=use_color))

    if args.exit_code and anomalies:
        sys.exit(1)


if __name__ == "__main__":
    main()
