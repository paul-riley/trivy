"""Read the latest running kernel for each report's certname using PE mutual TLS."""
import http.client
import json
import logging
import ssl
import time

from parser.file_helper import parse_created_at

logger = logging.getLogger("transformer")
MAX_FACT_AGE = 24 * 60 * 60


def kernel_releases(params, certnames):
    names = sorted(set(certnames))
    if not names:
        return {}
    query = ["extract", ["certname", "facts.kernelrelease", "timestamp"],
             ["in", "certname", ["array", names]]]
    conn = None
    try:
        context = ssl.create_default_context(cafile=params["ca_cert"])
        context.load_cert_chain(params["cert_file"], params["key_file"])
        conn = http.client.HTTPSConnection(params["host"], 8081, context=context, timeout=30)
        conn.request("POST", "/pdb/query/v4/inventory", json.dumps({"query": query}),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"PuppetDB returned HTTP {response.status}")
        rows = json.loads(response.read())
        now = int(time.time())
        releases = {}
        for row in rows:
            timestamp = parse_created_at(row.get("timestamp"))
            release = row.get("facts.kernelrelease")
            if timestamp and 0 <= now - timestamp <= MAX_FACT_AGE and isinstance(release, str) and release:
                releases[row["certname"]] = release
        if len(releases) < len(names):
            logger.warning("No recent kernel fact for %d reports; retaining their findings", len(names) - len(releases))
        return releases
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as exc:
        logger.warning("PuppetDB kernel lookup failed; retaining all findings: %s", exc)
        return {}
    finally:
        if conn is not None:
            conn.close()
