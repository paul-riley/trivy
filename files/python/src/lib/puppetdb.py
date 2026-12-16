"""Read kernel and package update facts for each report's certname using PE mutual TLS."""
import http.client
import json
import logging
import re
import ssl
import time

from parser.file_helper import parse_created_at

logger = logging.getLogger("transformer")
MAX_FACT_AGE = 24 * 60 * 60


def package_name(update):
    """Mirror PE's extract-kb-or-package-name, including its last-dot rule."""
    kb = re.search(r"KB(\d{7})\D", update)
    return kb[1] if kb else update.rsplit(".", 1)[0]


def patch_facts(params, certnames, *, pe_adv_patch_available, ignore_old_kernels):
    names = sorted(set(certnames))
    if not names or not (pe_adv_patch_available or ignore_old_kernels):
        return {}, None
    fields = ["certname", "timestamp"]
    if ignore_old_kernels:
        fields.append("facts.kernelrelease")
    if pe_adv_patch_available:
        fields.append("facts.pe_patch.package_updates")
    query = ["extract", fields,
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
        updates = {}
        for row in rows:
            timestamp = parse_created_at(row.get("timestamp"))
            if not timestamp or not 0 <= now - timestamp <= MAX_FACT_AGE:
                continue
            name = row["certname"]
            release = row.get("facts.kernelrelease")
            if ignore_old_kernels and isinstance(release, str) and release:
                releases[name] = release
            packages = row.get("facts.pe_patch.package_updates")
            if pe_adv_patch_available and isinstance(packages, list):
                updates[name] = {package_name(pkg) for pkg in packages if isinstance(pkg, str) and pkg}
        if ignore_old_kernels and len(releases) < len(names):
            logger.warning("No recent kernel fact for %d reports; skipping kernel filtering for them", len(names) - len(releases))
        if pe_adv_patch_available:
            if not updates:
                raise ValueError("No reports have recent package update facts")
            for name in set(names) - updates.keys():
                logger.warning("No recent package update fact for %s; excluding unverified findings", name)
        return releases, updates if pe_adv_patch_available else None
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as exc:
        if pe_adv_patch_available:
            raise RuntimeError(f"Cannot verify patch availability: {exc}") from exc
        logger.warning("PuppetDB kernel lookup failed; retaining all findings: %s", exc)
        return {}, None
    finally:
        if conn is not None:
            conn.close()
