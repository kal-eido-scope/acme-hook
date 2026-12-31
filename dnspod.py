"""DNSPod ACME DNS-01 hook (Python 3.8+, standard library only).

Set TENCENTCLOUD_SECRET_ID and TENCENTCLOUD_SECRET_KEY in the environment.
Non-empty values below override the environment variables.
Set DNS_PROPAGATION_WAIT_SECONDS to 0 to skip the wait after creation.
Set LOG_FILE to a file path to enable file logging. Leave it empty to disable.

    python dnspod.py add <domain> <value> <rrhost>
    python dnspod.py delete <domain> <value> <rrhost>

Use the DNSPod zone, a 43-character DNS-01 value and a relative record name.
"""

from __future__ import annotations
import hashlib
import hmac
import json
import urllib.error
import urllib.request
import sys
import time
from datetime import datetime, timezone
import logging
import os
import re
logger = logging.getLogger(__name__)

# ARGS
TENCENTCLOUD_SECRET_ID = ""     # 设置时会覆盖环境变量
TENCENTCLOUD_SECRET_KEY = ""    # 设置时会覆盖环境变量

DNS_PROPAGATION_WAIT_SECONDS = 60 * 3

LOG_LEVEL = logging.INFO
LOG_CONSOLE = True
LOG_FILE = "" # os.path.join(os.path.dirname(__file__), "dns.log")


# API
API_HOST = "dnspod.tencentcloudapi.com"
API_VERSION = "2021-03-23"
API_SERVICE = "dnspod"
API_ALGORITHM = "TC3-HMAC-SHA256"
TC3_TERMINATOR = "tc3_request"

SIGNED_HEADERS = ("content-type", "host")
RECORD_TYPE = "TXT"
RECORD_LINE = "默认"

# LOGGING
def setup_logger() -> None:
    handlers = []
    formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    level = LOG_LEVEL or logging.INFO
    log_file = LOG_FILE.strip()
    if not LOG_CONSOLE and not log_file:
        logger.disabled = True
        return
    if LOG_CONSOLE:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)
        handlers.append(stream_handler)
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)
    logging.basicConfig(level=level, handlers=handlers, force=True)

# SECRET
def get_secret_id() -> str:
    s_id = (TENCENTCLOUD_SECRET_ID or os.getenv("TENCENTCLOUD_SECRET_ID", "")).strip()
    if not s_id:
        msg = "No SecretId or environment variable TENCENTCLOUD_SECRET_ID set"
        raise ValueError(msg)
    return s_id

def get_secret_key() -> str:
    s_key = (TENCENTCLOUD_SECRET_KEY or os.getenv("TENCENTCLOUD_SECRET_KEY","")).strip()
    if not s_key:
        msg = "No SecretKey or environment variable TENCENTCLOUD_SECRET_KEY set"
        raise ValueError(msg)
    return s_key

# SIGNATURE
def hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(
        key,
        message.encode('utf-8'),
        hashlib.sha256
    ).digest()

def dict_to_sorted_plain_string(dic: dict[str,str], filter_keys: tuple[str, ...] | None = None) -> str:
    plain_text = ""
    for k, v in sorted(dic.items(), key=lambda x: x[0].lower()):
        if filter_keys is None or k.lower() in filter_keys:
            plain_text += f"{k.lower()}:{v.lower()}\n"
    return plain_text

def get_canonical_request(basic_headers: dict[str, str], payload: bytes) -> str:
    
    method = "POST"
    uri = "/"
    query_string = ""
    headers = dict_to_sorted_plain_string(basic_headers, SIGNED_HEADERS)
    signed_headers = ";".join(SIGNED_HEADERS)
    hashed_payload = hashlib.sha256(payload).hexdigest()
    return "\n".join(
        [method, uri, query_string, headers, signed_headers, hashed_payload]
    )

def get_string_to_sign(headers: dict[str, str], payload: bytes) -> str:
    request_timestamp = headers["X-TC-Timestamp"]
    dt = get_date_from_headers(headers)
    credential_scope = f"{dt}/{API_SERVICE}/{TC3_TERMINATOR}"
    canonical_request = get_canonical_request(headers, payload)
    hashed_canonical_request = hashlib.sha256(
        canonical_request.encode("utf-8")
    ).hexdigest()
    return "\n".join(
        [API_ALGORITHM, request_timestamp, credential_scope, hashed_canonical_request]
    )

def calculate_signature(headers: dict[str, str], payload: bytes) -> str:
    string_to_sign = get_string_to_sign(headers, payload)
    secret_key = get_secret_key()
    secret_date = hmac_sha256(
        ("TC3" + secret_key).encode(), 
        get_date_from_headers(headers)
    )
    secret_service = hmac_sha256(
        secret_date,
        API_SERVICE
    )
    secret_signing = hmac_sha256(
        secret_service,
        TC3_TERMINATOR
    )
    signature = hmac_sha256(
        secret_signing,
        string_to_sign
    )
    return signature.hex()

def get_authorization(headers: dict[str, str], payload: bytes) -> str:
    secret_id = get_secret_id()
    dt = get_date_from_headers(headers)
    signed_headers = ";".join(SIGNED_HEADERS)
    signature = calculate_signature(headers, payload)
    
    return (
        f"{API_ALGORITHM} Credential={secret_id}/{dt}/{API_SERVICE}/{TC3_TERMINATOR}, "
        f"SignedHeaders={signed_headers}, " 
        f"Signature={signature}"
    )


def get_date_from_headers(headers: dict[str, str]) -> str:
    timestamp = int(headers["X-TC-Timestamp"])
    return datetime.fromtimestamp(
        timestamp, timezone.utc
    ).strftime("%Y-%m-%d")

def get_headers(action: str, payload: bytes) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    timestamp = str(int(now.timestamp()))
    headers = {
        "Content-Type": "application/json",
        "Host": API_HOST,
        "X-TC-Action": action,
        "X-TC-Timestamp": timestamp,
        "X-TC-Language": "zh-CN",
        "X-TC-Version": API_VERSION
    }
    authorization = get_authorization(headers, payload)
    headers["Authorization"] = authorization
    return headers

# URLLIB
def check_response(response):
    status_code = response.getcode()
    if status_code != 200:
        raise RuntimeError(f"HTTP Status Code: {status_code}")
    raw_data = response.read()
    try:
        content = raw_data.decode("utf-8")
        data_dict = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise RuntimeError(f"Failed to parse response JSON: {e}")
    if not isinstance(data_dict, dict):
        raise RuntimeError("Invalid API response")
    response_body = data_dict.get("Response")
    if not isinstance(response_body, dict):
        raise RuntimeError("Invalid API response body")
    if "Error" in response_body:
        error_info = response_body["Error"]
        code = error_info.get("Code", "Unknown Code")
        message = error_info.get("Message", "Unknown Message")
        request_id = response_body.get("RequestId", "Unknown")
        raise RuntimeError(f"{code}: {message}, {request_id=}")
    if not response_body.get("RequestId"):
        raise RuntimeError("Invalid API response: missing RequestId")
    return response_body

def make_post_request(headers: dict, body: bytes):
    req = urllib.request.Request(
        f"https://{API_HOST}", 
        data=body, 
        headers=headers, 
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return check_response(response)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP Error {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"URL Error: {e.reason}") from e
    except TimeoutError as e:
        raise RuntimeError("Request timed out") from e


# INTERFACE
def call_api(action: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = get_headers(action, body)
    response = make_post_request(headers, body)
    logger.debug(f"{action} RequestId: {response.get('RequestId')}")
    return response

def add(domain: str, value: str, rrhost: str):
    data = {
        "Domain": domain,
        "SubDomain": rrhost,
        "RecordType": RECORD_TYPE,
        "RecordLine": RECORD_LINE,
        "Value": value,
    }
    call_api("CreateRecord", data)
    if DNS_PROPAGATION_WAIT_SECONDS > 0:
        logger.info(f"Waiting for DNS propagation ({DNS_PROPAGATION_WAIT_SECONDS} seconds)")
        time.sleep(DNS_PROPAGATION_WAIT_SECONDS)
    
def delete(domain: str, rec_id: int):
    data = {
        "Domain": domain,
        "RecordId": rec_id,
    }
    call_api("DeleteRecord", data)

def get_matched_record_id(domain: str, value: str, rrhost: str)-> int | None:
    data = {
        "Domain": domain,
        "SubDomain": rrhost,
        "RecordType":RECORD_TYPE,
        "ErrorOnEmpty": "no",
    }
    offset = 0
    limit = 100
    matched_ids = []
    while True:
        data["Offset"] = offset
        data["Limit"] = limit
        response = call_api("DescribeRecordList", data)
        records = response["RecordList"]

        for rec in records:
            if (
                rec.get("Name", "").lower() == rrhost.lower()
                and rec.get("Type") == RECORD_TYPE
                and rec.get("Value") == value 
                and rec.get("Line") == RECORD_LINE
            ):
                matched_ids.append(rec["RecordId"])
        if len(matched_ids) > 1:
            raise RuntimeError("Multiple matching TXT records found")
        if len(records) < limit:
            break
        offset += len(records)
    return matched_ids[0] if matched_ids else None

def main():
    setup_logger()
    if len(sys.argv) != 5:
        logger.error(f"Mismatched arguments count, expect 5, got {len(sys.argv)}")
        logger.error("Usage: script.py <add|delete> <domain> <txt_value> <rrhost>")
        sys.exit(1)

    action = sys.argv[1].lower()
    domain = sys.argv[2].strip()
    value = sys.argv[3]
    rrhost = sys.argv[4].strip()
    
    if not domain or not rrhost:
        raise ValueError("Domain and rrhost cannot be empty")
    
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ValueError("Invalid ACME DNS-01 validation value")
    
    if action == "add":
        add(domain, value, rrhost)
        logger.info(f"Successfully added {rrhost=} to {domain=}")
    elif action == "delete":
        rec_id = get_matched_record_id(domain, value, rrhost)
        if rec_id is not None:
            delete(domain, rec_id)
            logger.info(f"Successfully deleted: {rec_id=}")
        else:
            logger.info("TXT record not found, nothing to delete")
    else:
        logger.error(f"Unknown action: {action}")
        sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError) as e:
        logger.error(e, exc_info=logger.isEnabledFor(logging.DEBUG))
        sys.exit(1)