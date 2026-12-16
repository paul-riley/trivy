from os import system
from lib.config_helper import load_transformer_parameters

"""
This module handles the registration of a transformer using parameters loaded from a configuration file.

Functions:
    handle_registration(params): Attempts to register a transformer with the given parameters, retrying if necessary.
"""

from lib.pe_transformer_client import register_host, post_transformer_res_to_pe
import time
import logging
import sys
from parser.file_helper import get_report_files
from parser.report_parser import parse_reports
from lib.puppetdb import patch_facts
from os import path

# Configure logging, add StreamHandler to log to stdout for journalctl
logger = logging.getLogger("transformer")
handler = logging.StreamHandler(stream=sys.stdout)
logger.addHandler(handler)

TRANSFORMER_STATUS_CREATED = 201
TRANSFORMER_STATUS_PENDING = 202
TRANSFORMER_STATUS_EXISTS = 409
TRANSFORMER_MESSAGE_CREATED = 'Transformer ID registered'
TRANSFORMER_MESSAGE_OTHER = 'Another transformer with pending or active status exists'
MAX_RETRIES = 100
MIN_RETRIES = 1
MAX_RETRY_INTERVAL = 60
MIN_RETRY_INTERVAL = 1

# Remembers the newest scan date PE has accepted. PE rejects an upload whose scan date is not newer than the
# last one, but it does so before reading the (large) body and drops the connection, so the client sees an SSL
# error instead of the 409 and the run fails. Checking locally first lets "no new scan data" exit 0.
STATE_FILE = path.abspath(path.join(path.dirname(__file__), "..", "..", ".last_scan_date"))


def read_last_scan_date():
    try:
        with open(STATE_FILE) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def write_last_scan_date(scan_date):
    try:
        with open(STATE_FILE, "w") as f:
            f.write(str(int(scan_date)))
    except OSError as e:
        logger.warning(f"Could not record last scan date in {STATE_FILE}: {e}")


"""
Attempts to register a transformer with the given parameters, retrying if necessary.

Args:
    params (dict): A dictionary containing configuration parameters for the registration process.
        Expected keys:
            - "max_retries" (int): Maximum number of retry attempts. Defaults to 1 if not provided.
            - "retry_interval" (int): Interval in seconds between retry attempts. Defaults to 1 if not provided.

Returns:
    dict: The response from the registration attempt. Contains a 'status' key indicating the HTTP status code.
"""


def handle_registration(params):
    max_retries = int(params.get("max_retries", 1))

    if max_retries > MAX_RETRIES:
        max_retries = MAX_RETRIES
    elif max_retries < MIN_RETRIES:
        max_retries = MIN_RETRIES

    retry_interval = int(params.get("retry_interval", 1))

    if retry_interval > MAX_RETRY_INTERVAL:
        retry_interval = MAX_RETRY_INTERVAL
    elif retry_interval < MIN_RETRY_INTERVAL:
        retry_interval = MIN_RETRY_INTERVAL

    logger.info(f"Max retries: {max_retries}, retry interval: {retry_interval}")

    for _ in range(max_retries):
        res = register_host(params)

        # retry only if the transformer is in pending or created state
        if res["status"] not in [
            TRANSFORMER_STATUS_CREATED,
            TRANSFORMER_STATUS_PENDING,
        ]:
            return res
        logger.info(
            f"Registration pending with status {res['status']}. Retrying in {retry_interval} seconds."
        )
        time.sleep(retry_interval)
    return res


if __name__ == "__main__":
    pe_params = load_transformer_parameters(section="PE")

    # registration can be disabled by setting register=0 in the ini file
    register = int(pe_params.get("register",1))
    if bool(register):
        res = handle_registration(pe_params)
        if res["status"] == TRANSFORMER_STATUS_PENDING:
            logger.info("Registration successful. Transformer is Pending Activation.")
            exit(0)
        elif res['status'] == TRANSFORMER_STATUS_EXISTS:
            # confirm that transformer exists with correct id
            if res['data']['message'] == TRANSFORMER_MESSAGE_CREATED:
                logger.info("Transformer ID Registered and Active.")
            elif res['data']['message'] == TRANSFORMER_MESSAGE_OTHER:
                logger.error("Transformer with different ID is in Active or Pending State.")
                exit(1)
            else:
                logger.error("Registration failed. {}".format(res))
                exit(1)
        else:
            logger.error("Registration failed. {}".format(res))
            exit(1)
    else:
        logger.info("Registration disabled.")

    params = load_transformer_parameters(section="TRIVY")

    reports = get_report_files(params["report_dir"])
    if not reports:
        logger.error("No Trivy reports found")
        exit(1)

    patch_fix_exists = params.get("patch_fix_exists", "1") not in ("0", "false", "False")
    try:
        kernels, updates = patch_facts(
            pe_params, (hostname for _, hostname, _ in reports),
            pe_adv_patch_available=params.get("pe_adv_patch_available", "1").lower() not in ("0", "false"),
            ignore_old_kernels=params.get("ignore_old_kernels", "1").lower() not in ("0", "false"),
        )
    except RuntimeError as exc:
        logger.error("%s; skipping upload", exc)
        exit(1)
    data, scan_end_date = parse_reports(reports, patch_fix_exists, kernels, updates)
    if not data or scan_end_date is None:
        logger.error("Error parsing scan reports")
        exit(1)

    last_scan_date = read_last_scan_date()
    if last_scan_date is not None and int(scan_end_date) <= last_scan_date:
        logger.info("No new scan data since the last upload (scan date {}). Nothing to do.".format(int(scan_end_date)))
        exit(0)

    res = post_transformer_res_to_pe(pe_params,data,int(scan_end_date))
    
    if res['status'] == 201:
        write_last_scan_date(scan_end_date)
        logger.info("Results added successfully")
        exit(0)
    elif res['status'] == 409:
        write_last_scan_date(scan_end_date)
        logger.info("Scan date is equal or prior to the last scan date. Nothing to do.")
        exit(0)
    elif res['status'] == 400:
        logger.error(f"Error adding results: {res['data']}")
        exit(1)
    else:
        logger.error(f"Error adding results: {res}")
        exit(1)
