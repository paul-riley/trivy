import json
import logging
import os
from datetime import datetime, timezone

logger = logging.getLogger("transformer")


def parse_created_at(value):
    """Convert a Trivy ``CreatedAt`` string (RFC 3339) to an epoch integer, or None."""
    if not value:
        return None
    try:
        # Trivy emits nanosecond precision and a trailing Z, e.g. 2025-01-02T03:04:05.123456789Z
        value = value.strip().replace("Z", "+00:00")
        if "." in value:
            head, rest = value.split(".", 1)
            frac = ""
            tz = ""
            for i, ch in enumerate(rest):
                if ch in "+-":
                    frac, tz = rest[:i], rest[i:]
                    break
            else:
                frac = rest
            value = f"{head}.{frac[:6]}{tz}"
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        return None


def get_report_files(directory_path):
    """
    Find Trivy JSON reports in a directory.

    One report per host is expected, named ``<hostname>.json`` and produced by
    ``trivy rootfs --format json``. Files that are not Trivy reports are skipped.

    Returns a list of ``(path, hostname, scan_timestamp)`` tuples.
    """
    logger.info(f"Searching for Trivy reports in directory {directory_path}")
    if not os.path.isdir(directory_path):
        logger.error(f"The provided path {directory_path} is not a directory.")
        return []

    reports = []
    for filename in sorted(os.listdir(directory_path)):
        if not filename.endswith(".json"):
            logger.info(f"Skipping non-JSON file {filename}")
            continue
        path = os.path.join(directory_path, filename)
        try:
            with open(path) as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            logger.error(f"Error reading {path}: {e}")
            continue
        if not isinstance(doc, dict) or "SchemaVersion" not in doc:
            logger.info(f"Skipping {filename}: not a Trivy report")
            continue
        timestamp = parse_created_at(doc.get("CreatedAt")) or int(os.path.getmtime(path))
        hostname = os.path.splitext(filename)[0]
        reports.append((path, hostname, timestamp))

    logger.info(f"Found {len(reports)} Trivy report(s)")
    return reports
