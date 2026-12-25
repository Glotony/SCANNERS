from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import time

from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import aiohttp
from dotenv import load_dotenv
from torrentool.api import Torrent
from pymongo import MongoClient


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

OPSWAT_API_KEY = os.getenv("OPSWAT_API_KEY")
OPSWAT_URL = os.getenv(
    "OPSWAT_URL", "https://api.metadefender.com/v4"
).rstrip("/")

FILESCAN_API_KEY = os.getenv("FILESCAN_API_KEY")
FILESCAN_URL = os.getenv(
    "FILESCAN_URL", "https://www.filescan.io/api"
).rstrip("/")

MONGO_URI = os.getenv(
    "MONGO_URI", "mongodb://localhost:27017"
).strip()

MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "OSWT").strip()

REQUEST_INTERVAL = 5
REQUEST_TIMEOUT = 30

TORRENT_DIR = Path("__torrent__")
CLEAN_DIR = Path("cleaned_torrents")
MALICIOUS_DIR = Path("malicious_torrents")

PEERS_JSON = Path("peers.json")
DANGER_PEERS_JSON = Path("danger_peers_opswat.json")

RESULT_FILE = Path("opswat_results.json")

REQUEST_INTERVAL = 5
PEER_REQUEST_INTERVAL = 15
REQUEST_TIMEOUT = 30


# ============================================================
# MONGODB: LOCALHOST ONLY
# ============================================================

client = None
db = None

blocklist_domains_col = None
blocklist_ips_col = None

KNOWN_BAD_DOMAINS: set[str] = set()
KNOWN_BAD_IPS: set[str] = set()

BLOCKLISTS_LOADED = False


def connect_mongodb() -> None:
    global client, db
    global blocklist_domains_col, blocklist_ips_col

    parsed = urlparse(MONGO_URI)

    if parsed.scheme not in {"mongodb", "mongodb+srv"}:
        raise RuntimeError("Invalid MongoDB URI scheme")

    if parsed.scheme == "mongodb+srv":
        raise RuntimeError("Remote MongoDB connections are disabled")

    if parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RuntimeError(
            "SCANNERS only permits locally hosted MongoDB"
        )

    if MONGO_DB_NAME != "OSWT":
        raise RuntimeError(
            "This scanner is configured for the local OSWT database"
        )

    client = MongoClient(
        MONGO_URI,
        serverSelectionTimeoutMS=5000
    )

    client.admin.command("ping")

    db = client[MONGO_DB_NAME]

    # Exact existing collection names.
    blocklist_domains_col = db["Blocked_domains"]
    blocklist_ips_col = db["Blocked_ips"]

    print("[MongoDB] Local connection established")
    print("[MongoDB] Database: OSWT")
    print("[MongoDB] Collections: Blocked_domains, Blocked_ips")


def load_blocklists() -> None:
    global BLOCKLISTS_LOADED

    if db is None:
        return

    KNOWN_BAD_DOMAINS.clear()
    KNOWN_BAD_IPS.clear()

    for item in blocklist_domains_col.find({}, {"domain": 1}):
        domain = item.get("domain")
        if domain:
            KNOWN_BAD_DOMAINS.add(domain.lower())

    for item in blocklist_ips_col.find({}, {"ip": 1}):
        ip = item.get("ip")
        if ip:
            KNOWN_BAD_IPS.add(ip)

    BLOCKLISTS_LOADED = True

    print(
        f"[MongoDB] Loaded {len(KNOWN_BAD_DOMAINS)} domains "
        f"and {len(KNOWN_BAD_IPS)} IPs"
    )


def ensure_blocklists() -> None:
    if not BLOCKLISTS_LOADED:
        load_blocklists()


def append_to_blocklist_domain(domain: str) -> None:
    domain = domain.strip().rstrip(".").lower()

    if not domain or blocklist_domains_col is None:
        return

    blocklist_domains_col.update_one(
        {"domain": domain},
        {
            "$setOnInsert": {
                "domain": domain,
                "blocked_at": int(time.time()),
                "source": "OPSWAT"
            }
        },
        upsert=True
    )

    KNOWN_BAD_DOMAINS.add(domain)


def append_to_blocklist_ip(ip: str) -> None:
    ip = str(ipaddress.ip_address(ip.strip()))

    if blocklist_ips_col is None:
        return

    blocklist_ips_col.update_one(
        {"ip": ip},
        {
            "$setOnInsert": {
                "ip": ip,
                "blocked_at": int(time.time()),
                "source": "OPSWAT"
            }
        },
        upsert=True
    )

    KNOWN_BAD_IPS.add(ip)


def remove_blocked_ip(ip: str) -> None:
    if blocklist_ips_col is None:
        return

    blocklist_ips_col.delete_one({"ip": ip})
    KNOWN_BAD_IPS.discard(ip)


def is_known_bad_domain(value: str) -> bool:
    host = urlparse(value).hostname or value
    return host.rstrip(".").lower() in KNOWN_BAD_DOMAINS


def is_known_bad_ip(ip: str) -> bool:
    return ip in KNOWN_BAD_IPS


# ============================================================
# ERRORS AND HTTP
# ============================================================

class ProviderError(RuntimeError):
    pass


class ProviderRateLimitError(ProviderError):
    pass

async def request_json(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    *,
    provider: str,
    api_key: str,
    auth_header: str,
    allow_404: bool = False,
    headers: dict[str, str] | None = None,
    **kwargs: Any
) -> dict[str, Any] | None:

    if not api_key:
        raise ProviderError(f"{provider} API key missing")

    request_headers = {
        **(headers or {}),
        auth_header: api_key,
        "Accept": "application/json"
    }

    timeout = aiohttp.ClientTimeout(
        total=REQUEST_TIMEOUT
    )

    async with session.request(
        method,
        url,
        headers=request_headers,
        timeout=timeout,
        **kwargs
    ) as response:

        body = await response.text()

        if response.status == 404 and allow_404:
            return None

        if response.status == 429:
            raise ProviderRateLimitError(
                f"{provider} rate limit: "
                f"{response.headers.get('Retry-After', 'unknown')}"
            )

        if not 200 <= response.status < 300:
            raise ProviderError(
                f"{provider} HTTP {response.status}: {body[:1500]}"
            )

        try:
            result = json.loads(body) if body else {}
        except json.JSONDecodeError as exc:
            raise ProviderError(
                f"{provider} returned invalid JSON"
            ) from exc

        if not isinstance(result, dict):
            raise ProviderError(
                f"{provider} returned unexpected JSON"
            )

        return result

async def md_request(
    session: aiohttp.ClientSession,
    method: str,
    path: str,
    **kwargs: Any
) -> dict[str, Any] | None:

    return await request_json(
        session,
        method,
        f"{OPSWAT_URL}/{path.lstrip('/')}",
        provider="MetaDefender Cloud",
        api_key=OPSWAT_API_KEY,
        auth_header="apikey",
        **kwargs
    )


async def fs_request(
    session: aiohttp.ClientSession,
    method: str,
    path: str,
    **kwargs: Any
) -> dict[str, Any] | None:

    return await request_json(
        session,
        method,
        f"{FILESCAN_URL}/{path.lstrip('/')}",
        provider="FileScan.io",
        api_key=FILESCAN_API_KEY,
        auth_header="X-Api-Key",
        **kwargs
    )


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()

    with Path(path).open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


# ============================================================
# METADEFENDER: IOC REPUTATION
# ============================================================

async def md_ioc(
    kind: str,
    value: str,
    session: aiohttp.ClientSession
) -> dict[str, Any]:

    payload = await md_request(
        session,
        "GET",
        f"{kind}/{quote(value, safe='')}",
        allow_404=True
    )

    if payload is None:
        return {
            "provider": "MetaDefender Cloud",
            "status": "not_found",
            "observable": value
        }

    lookup = payload.get("lookup_results") or {}
    detected = lookup.get("detected_by")

    return {
        "provider": "MetaDefender Cloud",
        "status": (
            "unknown" if detected is None
            else "detected" if detected > 0
            else "no_detection"
        ),
        "observable": value,
        "detected_by": detected,
        "sources": lookup.get("sources", []),
        "raw": payload
    }


async def check_ip_opswat(ip, session):
    ip = str(ipaddress.ip_address(ip.strip()))
    return await md_ioc("ip", ip, session)


async def check_domain_opswat(domain, session):
    domain = domain.strip().rstrip(".").lower()

    if not domain or "://" in domain or "/" in domain:
        raise ValueError("Invalid domain")

    return await md_ioc("domain", domain, session)


async def check_url_opswat(url, session):
    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid HTTP(S) URL")

    return await md_ioc("url", url, session)


# ============================================================
# METADEFENDER: FILE SCANNING
# ============================================================

def md_file_result(payload: dict) -> dict:

    scan = payload.get("scan_results") or {}
    info = payload.get("file_info") or {}

    return {
        "provider": "MetaDefender Cloud",
        "status": (
            "completed"
            if scan.get("progress_percentage") == 100
            else "in_progress"
        ),
        "filename": info.get("display_name"),
        "sha256": info.get("sha256"),
        "data_id": payload.get("data_id"),
        "progress_percentage": scan.get("progress_percentage"),
        "detected_by": scan.get("total_detected_avs"),
        "total_avs": scan.get("total_avs"),
        "scan_result": scan.get("scan_all_result_a"),
        "scan_result_code": scan.get("scan_all_result_i"),
        "engine_results": scan.get("scan_details", {}),
        "raw": payload
    }


async def lookup_hash_opswat(file_hash, session):

    if len(file_hash) not in {32, 40, 64}:
        raise ValueError("Invalid file hash")

    payload = await md_request(
        session,
        "GET",
        f"hash/{quote(file_hash, safe='')}",
        allow_404=True
    )

    if payload is None:
        return {"status": "not_found"}

    return md_file_result(payload)


async def upload_file_opswat(
    file_path,
    session,
    private_processing=False
):

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(path)

    form = aiohttp.FormData()

    with path.open("rb") as file:
        form.add_field(
            "file",
            file,
            filename=path.name,
            content_type="application/octet-stream"
        )

        payload = await md_request(
            session,
            "POST",
            "file",
            headers={
                "filename": path.name,
                "privateprocessing": (
                    "1" if private_processing else "0"
                ),
                "rule": "multiscan"
            },
            data=form
        )

    if not payload or not payload.get("data_id"):
        raise ProviderError("MetaDefender did not return data_id")

    return payload


async def get_file_report_opswat(data_id, session):

    payload = await md_request(
        session,
        "GET",
        f"file/{quote(data_id, safe='')}"
    )

    return md_file_result(payload or {})


async def wait_for_file_scan_opswat(data_id, session):

    while True:
        result = await get_file_report_opswat(
            data_id, session
        )

        if result["status"] == "completed":
            return result

        await asyncio.sleep(REQUEST_INTERVAL)


async def scan_file_opswat(
    file_path,
    session,
    private_processing=False
):

    path = Path(file_path)
    digest = sha256_file(path)

    existing = await lookup_hash_opswat(digest, session)

    if existing.get("status") == "completed":
        existing.update(
            filename=path.name,
            sha256=digest,
            source="hash_lookup"
        )
        return existing

    if existing.get("status") == "in_progress":
        data_id = existing.get("data_id")

        if data_id:
            result = await wait_for_file_scan_opswat(
                data_id, session
            )
            result.update(
                filename=path.name,
                sha256=digest,
                source="existing_scan"
            )
            return result

    upload = await upload_file_opswat(
        path,
        session,
        private_processing=private_processing
    )

    result = await wait_for_file_scan_opswat(
        upload["data_id"], session
    )

    result.update(
        filename=path.name,
        sha256=digest,
        source="uploaded"
    )

    return result


# ============================================================
# FILESCAN.IO: IOC REPUTATION
# ============================================================

FILESCAN_DANGEROUS = {
    "malicious",
    "likely_malicious",
    "suspicious"
}

FILESCAN_CLEAN = {
    "no_threat",
    "benign"
}


async def check_ioc_filescan(
    kind,
    value,
    session
):

    if kind not in {"ip", "domain", "url"}:
        raise ValueError("Invalid IOC type")

    payload = await fs_request(
        session,
        "GET",
        f"reputation/{kind}",
        params={"ioc_value": value},
        allow_404=True
    )

    verdict = str(
        (payload or {}).get("overall_verdict") or "unknown"
    ).lower()

    return {
        "provider": "FileScan.io",
        "status": verdict,
        "overall_verdict": verdict,
        "observable": value,
        "raw": payload
    }


async def check_ip_filescan(ip, session):
    ip = str(ipaddress.ip_address(ip.strip()))
    return await check_ioc_filescan("ip", ip, session)


async def check_domain_filescan(domain, session):
    domain = domain.strip().rstrip(".").lower()
    return await check_ioc_filescan("domain", domain, session)


async def check_url_filescan(url, session):
    return await check_ioc_filescan("url", url, session)


async def lookup_hash_filescan(file_hash, session):

    payload = await fs_request(
        session,
        "GET",
        "reputation/hash",
        params={"sha256": file_hash},
        allow_404=True
    )

    verdict = str(
        (payload or {}).get("overall_verdict") or "unknown"
    ).lower()

    return {
        "provider": "FileScan.io",
        "status": verdict,
        "overall_verdict": verdict,
        "sha256": file_hash,
        "raw": payload
    }


# ============================================================
# FILESCAN.IO: FILE SCANNING
# ============================================================

async def upload_file_filescan(
    file_path,
    session,
    is_private=True
):

    path = Path(file_path)

    form = aiohttp.FormData()
    form.add_field("is_private", str(is_private).lower())

    with path.open("rb") as file:
        form.add_field(
            "file",
            file,
            filename=path.name,
            content_type="application/octet-stream"
        )

        payload = await fs_request(
            session,
            "POST",
            "scan/file",
            data=form
        )

    if not payload or not payload.get("flow_id"):
        raise ProviderError("FileScan did not return flow_id")

    return payload


def parse_filescan_report(payload):

    reports = payload.get("reports") or {}

    states = []
    verdicts = []
    summaries = []

    if isinstance(reports, dict):

        for report_id, report in reports.items():

            if not isinstance(report, dict):
                continue

            state = str(
                report.get("overallState") or "unknown"
            ).lower()

            states.append(state)

            final = report.get("finalVerdict") or {}

            verdict = str(
                final.get("verdict") or "unknown"
            ).lower()

            if verdict != "unknown":
                verdicts.append(verdict)

            summaries.append({
                "report_id": report_id,
                "overall_state": state,
                "verdict": verdict,
                "file": report.get("file") or {}
            })

    archive = payload.get("sourceArchive") or {}

    archive_verdict = None

    if isinstance(archive, dict) and archive.get("verdict"):
        archive_verdict = str(
            archive["verdict"]
        ).lower()

        verdicts.append(archive_verdict)

    verdicts = list(dict.fromkeys(verdicts))

    if not verdicts:
        verdict = "unknown"
    elif len(verdicts) == 1:
        verdict = verdicts[0]
    else:
        verdict = "mixed"

    all_finished = payload.get("allFinished") is True

    downloads_done = (
        payload.get("allFilesDownloadFinished") is True
    )

    additional_done = (
        payload.get("allAdditionalStepsDone") is True
    )

    reports_ok = bool(states) and all(
        state in {"success", "success_partial"}
        for state in states
    )

    if all_finished and not reports_ok:
        status = "failed"

    elif all_finished and downloads_done and additional_done:
        status = "completed"

    elif all_finished:
        status = "primary_completed"

    else:
        status = "in_progress"

    return {
        "provider": "FileScan.io",
        "status": status,
        "all_finished": all_finished,
        "all_files_download_finished": downloads_done,
        "all_additional_steps_done": additional_done,
        "report_states": states,
        "reports": summaries,
        "reports_amount": payload.get("reportsAmount"),
        "flow_id": payload.get("flowId"),
        "verdict": verdict,
        "verdicts": verdicts,
        "archive_verdict": archive_verdict,
        "raw": payload
    }


async def get_file_report_filescan(
    flow_id,
    session,
    url_report=False
):

    params = [
        ("filter", "general"),
        ("filter", "overallState"),
        ("filter", "finalVerdict")
    ]

    if url_report:
        params.append(("filter", "ur:renderResults"))

    payload = await fs_request(
        session,
        "GET",
        f"scan/{quote(flow_id, safe='')}/report",
        params=params
    )

    return parse_filescan_report(payload or {})


async def wait_for_file_scan_filescan(
    flow_id,
    session,
    url_report=False
):

    while True:

        result = await get_file_report_filescan(
            flow_id,
            session,
            url_report=url_report
        )

        if result["status"] in {"completed", "failed"}:
            return result

        await asyncio.sleep(REQUEST_INTERVAL)


async def scan_file_filescan(
    file_path,
    session,
    is_private=True
):

    path = Path(file_path)
    digest = sha256_file(path)

    existing = await lookup_hash_filescan(
        digest, session
    )

    if existing.get("status") in FILESCAN_DANGEROUS:
        existing.update(
            filename=path.name,
            source="hash_reputation"
        )
        return existing

    upload = await upload_file_filescan(
        path,
        session,
        is_private=is_private
    )

    result = await wait_for_file_scan_filescan(
        upload["flow_id"], session
    )

    result.update(
        filename=path.name,
        sha256=digest,
        source="uploaded"
    )

    return result


# ============================================================
# FILESCAN.IO: URL SANDBOX
# ============================================================

async def upload_url_filescan(
    url,
    session,
    is_private=True
):

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid HTTP(S) URL")

    form = aiohttp.FormData()
    form.add_field("url", url)
    form.add_field("is_private", str(is_private).lower())

    payload = await fs_request(
        session,
        "POST",
        "scan/url",
        data=form
    )

    if not payload or not payload.get("flow_id"):
        raise ProviderError("FileScan URL upload failed")

    return payload


async def scan_url_filescan(
    url,
    session,
    is_private=True
):

    upload = await upload_url_filescan(
        url, session, is_private
    )

    result = await wait_for_file_scan_filescan(
        upload["flow_id"],
        session,
        url_report=True
    )

    result["observable"] = url

    return result


# ============================================================
# DUAL-PROVIDER VERDICT HANDLING
# ============================================================

def provider_verdicts(result):

    values = result.get("verdicts") or []

    if not values:
        values = [
            result.get("overall_verdict"),
            result.get("verdict"),
            result.get("archive_verdict")
        ]

    for report in result.get("reports") or []:
        if isinstance(report, dict):
            values.append(report.get("verdict"))

    return list(dict.fromkeys(
        str(value).strip().lower()
        for value in values
        if value and str(value).lower() not in {
            "unknown", "mixed"
        }
    ))


def is_threat(result):

    provider = result.get("provider")

    if provider == "MetaDefender Cloud":
        detected = result.get("detected_by")
        return (
            isinstance(detected, int)
            and not isinstance(detected, bool)
            and detected > 0
        )

    return any(
        verdict in FILESCAN_DANGEROUS
        for verdict in provider_verdicts(result)
    )


def is_clean(result):

    provider = result.get("provider")

    if provider == "MetaDefender Cloud":
        return (
            result.get("status") == "completed"
            and result.get("progress_percentage") == 100
            and result.get("detected_by") == 0
        )

    if provider == "FileScan.io":

        return (
            result.get("status") == "completed"
            and result.get("all_finished") is True
            and result.get("all_files_download_finished") is True
            and result.get("all_additional_steps_done") is True
            and bool(result.get("report_states"))
            and all(
                state in {"success", "success_partial"}
                for state in result["report_states"]
            )
            and bool(provider_verdicts(result))
            and all(
                verdict in FILESCAN_CLEAN
                for verdict in provider_verdicts(result)
            )
        )

    return False


def overall_status(providers):

    if any(is_threat(result) for result in providers.values()):
        return "threat_detected"

    if (
        is_clean(providers.get("metadefender_cloud", {}))
        and is_clean(providers.get("filescan_io", {}))
    ):
        return "no_detection"

    return "inconclusive"


# ============================================================
# DUAL-PROVIDER FILE SCANNING
# ============================================================

async def optional_provider(name, enabled, operation):

    if not enabled:
        return {
            "provider": name,
            "status": "not_configured"
        }

    try:
        return await operation()

    except asyncio.CancelledError:
        raise

    except Exception as exc:
        return {
            "provider": name,
            "status": "error",
            "error": str(exc)
        }


async def scan_file_both(
    file_path,
    session,
    private_processing=False,
    filescan_private=True
):

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(path)

    md, fs = await asyncio.gather(

        optional_provider(
            "MetaDefender Cloud",
            bool(OPSWAT_API_KEY),
            lambda: scan_file_opswat(
                path,
                session,
                private_processing
            )
        ),

        optional_provider(
            "FileScan.io",
            bool(FILESCAN_API_KEY),
            lambda: scan_file_filescan(
                path,
                session,
                filescan_private
            )
        )
    )

    providers = {
        "metadefender_cloud": md,
        "filescan_io": fs
    }

    return {
        "filename": path.name,
        "sha256": sha256_file(path),
        "providers": providers,
        "overall_status": overall_status(providers)
    }


# ============================================================
# DUAL-PROVIDER IOC CHECKING
# ============================================================

async def check_ioc_both(kind, value, session, persist=True):

    md_functions = {
        "ip": check_ip_opswat,
        "domain": check_domain_opswat,
        "url": check_url_opswat
    }

    fs_functions = {
        "ip": check_ip_filescan,
        "domain": check_domain_filescan,
        "url": check_url_filescan
    }

    md, fs = await asyncio.gather(

        optional_provider(
            "MetaDefender Cloud",
            bool(OPSWAT_API_KEY),
            lambda: md_functions[kind](value, session)
        ),

        optional_provider(
            "FileScan.io",
            bool(FILESCAN_API_KEY),
            lambda: fs_functions[kind](value, session)
        )
    )

    providers = {
        "metadefender_cloud": md,
        "filescan_io": fs
    }

    status = overall_status(providers)

    if persist and status != "no_detection":
        await asyncio.to_thread(append_to_blocklist_ip, ip)

        if kind == "ip":
            await asyncio.to_thread(
                append_to_blocklist_ip, value
            )

        elif kind == "domain":
            await asyncio.to_thread(
                append_to_blocklist_domain, value
            )

        elif kind == "url":
            host = urlparse(value).hostname

            if host:
                try:
                    ip = str(ipaddress.ip_address(host))
                    await asyncio.to_thread(
                        append_to_blocklist_ip, ip
                    )
                except ValueError:
                    await asyncio.to_thread(
                        append_to_blocklist_domain, host
                    )

    return {
        "observable": value,
        "providers": providers,
        "overall_status": status
    }


async def check_ip_both(ip, session, persist=True):

    ip = str(ipaddress.ip_address(ip.strip()))

    return await check_ioc_both(
        "ip", ip, session, persist
    )


async def check_domain_both(domain, session, persist=True):

    domain = domain.strip().rstrip(".").lower()

    return await check_ioc_both(
        "domain", domain, session, persist
    )


async def check_url_both(url, session, persist=True):

    return await check_ioc_both(
        "url", url, session, persist
    )



# ============================================================
# TORRENT TRACKER CHECKING AND CLEANING
# ============================================================

TRACKER_CONNECT_TIMEOUT = 5


def tracker_is_known_bad(host: str) -> bool:
    host = host.strip().rstrip(".").lower()
    try:
        ip = str(ipaddress.ip_address(host))
        return ip in KNOWN_BAD_IPS
    except ValueError:
        return any(
            host == domain or host.endswith("." + domain)
            for domain in KNOWN_BAD_DOMAINS
        )


async def resolve_tracker_host(host: str) -> bool:
    try:
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_DGRAM),
            timeout=TRACKER_CONNECT_TIMEOUT,
        )
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def tracker_http_reachable(parsed) -> bool:
    writer = None
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                parsed.hostname,
                port,
                ssl=parsed.scheme == "https",
            ),
            timeout=TRACKER_CONNECT_TIMEOUT,
        )
        return True
    except (OSError, ValueError, asyncio.TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def check_tracker_opswat(url: str, session: aiohttp.ClientSession):
    parsed = urlparse(url.strip())
    host = parsed.hostname

    if not host:
        return {"observable": url, "overall_status": "inconclusive"}

    if parsed.scheme in {"http", "https"}:
        return await check_url_both(url, session, persist=False)

    if parsed.scheme == "udp":
        try:
            ip = str(ipaddress.ip_address(host))
            return await check_ip_both(ip, session, persist=False)
        except ValueError:
            return await check_domain_both(host, session, persist=False)

    return {"observable": url, "overall_status": "inconclusive"}


def tracker_has_threat(reputation: dict[str, Any]) -> bool:
    if reputation.get("overall_status") == "threat_detected":
        return True

    providers = reputation.get("providers") or {}
    return any(
        is_threat(result)
        for result in providers.values()
        if isinstance(result, dict)
    )


async def block_tracker_host(host: str) -> None:
    try:
        ip = str(ipaddress.ip_address(host))
        await asyncio.to_thread(append_to_blocklist_ip, ip)
        print(f"Blocked IP saved in DB: {ip}")
    except ValueError:
        domain = host.strip().rstrip(".").lower()
        await asyncio.to_thread(append_to_blocklist_domain, domain)
        print(f"Blocked domain saved in DB: {domain}")


async def clean_torrent_opswat(
    file_path,
    session: aiohttp.ClientSession,
) -> dict[str, Any]:
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(path)

    torrent = Torrent.from_file(str(path))
    original_tiers = torrent.announce_urls or []

    if isinstance(original_tiers, str):
        original_tiers = [[original_tiers]]

    original_tiers = [
        [tier] if isinstance(tier, str) else list(tier)
        for tier in original_tiers
        if tier
    ]

    if not original_tiers and torrent.announce:
        original_tiers = [[torrent.announce]]

    retained_tiers = []
    removed_urls = []
    tracker_results = []
    malicious_found = False

    print(f"\n🔎 {path.name}")

    for tier in original_tiers:
        retained_tier = []

        for url in tier:
            url = str(url).strip()
            parsed = urlparse(url)
            host = parsed.hostname

            if not host or parsed.scheme not in {"udp", "http", "https"}:
                removed_urls.append(url)
                tracker_results.append({
                    "url": url,
                    "status": "invalid_tracker",
                })
                print(f"→ {url} :: ⚠️ invalid_tracker")
                continue

            # 1. Check the local MongoDB blocklists first.
            if tracker_is_known_bad(host):
                removed_urls.append(url)
                malicious_found = True
                tracker_results.append({
                    "url": url,
                    "status": "malicious_known",
                })
                print(f"→ {url} :: ✅ malicious_known")
                continue

            # 2. Check both reputation providers.
            reputation = await check_tracker_opswat(url, session)

            # 3. One positive threat result is enough to block.
            if tracker_has_threat(reputation):
                await block_tracker_host(host)
                removed_urls.append(url)
                malicious_found = True
                tracker_results.append({
                    "url": url,
                    "status": "auto_blocked",
                    "reputation": reputation,
                })
                print(f"→ {url} :: ✅ auto_blocked")
                continue

            # 4. No confirmed threat: check connectivity.
            if parsed.scheme == "udp":
                reachable = await resolve_tracker_host(host)
                status = "udp_resolves" if reachable else "udp_unresolved"
            else:
                reachable = await tracker_http_reachable(parsed)
                status = "reachable" if reachable else "unreachable"

            # Connectivity failure is not a malware verdict.
            retained_tier.append(url)
            tracker_results.append({
                "url": url,
                "status": status,
                "reputation": reputation,
            })

            symbol = "✅" if reachable else "⚠️"
            print(f"→ {url} :: {symbol} {status}")

        if retained_tier:
            retained_tiers.append(retained_tier)

    # Preserve the original announce tiers and tracker ordering.
    torrent.announce_urls = retained_tiers
    torrent.announce = (
        retained_tiers[0][0] if retained_tiers else None
    )

    output_dir = MALICIOUS_DIR if malicious_found else CLEAN_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    output_path = output_dir / f"{path.stem}_cleaned{path.suffix}"
    torrent.to_file(str(output_path))

    if removed_urls:
        log_path = output_dir / f"{path.stem}_removed.txt"
        log_path.write_text("\n".join(removed_urls), encoding="utf-8")

    result = {
        "filename": path.name,
        "output": str(output_path),
        "removed": removed_urls,
        "retained": [
            url for tier in retained_tiers for url in tier
        ],
        "issues": malicious_found,
        "malicious_detected": malicious_found,
        "tracker_results": tracker_results,
    }

    print(f"📂 Saved: {output_path}")
    return result


async def clean_torrents_opswat(torrent_dir=TORRENT_DIR):
    if db is None:
        raise RuntimeError("Local MongoDB is not connected")

    ensure_blocklists()

    source = Path(torrent_dir)
    if not source.is_dir():
        print(f"[OPSWAT] Missing directory: {source}")
        return []

    files = sorted(
        p for p in source.iterdir()
        if p.is_file() and p.suffix.lower() == ".torrent"
    )

    if not files:
        print(f"[OPSWAT] No torrent files found in {source}")
        return []

    results = []

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
    ) as session:
        for index, path in enumerate(files):
            try:
                result = await clean_torrent_opswat(path, session)
                results.append(result)
                save_result(result)
            except Exception as exc:
                print(f"[OPSWAT] Torrent error {path.name}: {exc}")

            if index < len(files) - 1:
                await asyncio.sleep(REQUEST_INTERVAL)

    return results


# ============================================================
# PEER JSON -> MongoDB CHECK -> OPSWAT -> DANGER JSON
# ============================================================

async def scan_peers_opswat(
    peers_file=PEERS_JSON,
    danger_file=DANGER_PEERS_JSON
):
    if db is None:
        raise RuntimeError("Local MongoDB is not connected")

    ensure_blocklists()

    path = Path(peers_file)

    if not path.is_file():
        print(f"[OPSWAT] {path} missing, skipping peer scan")
        return []

    peers = json.loads(
        path.read_text(encoding="utf-8")
    )

    if not isinstance(peers, list):
        raise ValueError("peers.json must contain a JSON array")

    danger_peers = []

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
    ) as session:

        # Process peer IPs sequentially, one at a time.
        for raw_ip in peers:

            # Validate and normalize the IP.
            try:
                ip = str(
                    ipaddress.ip_address(str(raw_ip).strip())
                )
            except ValueError:
                print(f"[OPSWAT] Invalid peer IP: {raw_ip}")
                continue

            # 1. Check MongoDB before making API requests.
            if is_known_bad_ip(ip):
                print(
                    f"{ip} already blocked, "
                    "skipping OPSWAT check"
                )
                continue

            # 2. Check this new IP with both OPSWAT providers.
            print(f"Checking OPSWAT for peer {ip} ...", end=" ")

            try:
                result = await check_ip_both(
                    ip,
                    session,
                    persist=True
                )

                status = result.get(
                    "overall_status",
                    "inconclusive"
                )

                # 3. Either provider detecting a threat
                # causes check_ip_both() to save the IP
                # to MongoDB Blocked_ips.
                if status == "threat_detected":

                    print("Malicious/Suspicious!")

                    danger_peers.append(ip)

                    # Already persisted by check_ip_both().
                    # Do not insert it a second time.

                # 4. Both providers must report clean.
                elif status == "no_detection":

                    print("✅ Clean")

                # 5. Errors, missing results, and incomplete
                # verdicts do not get treated as clean or malicious.
                else:

                    print(
                        "⚠️ Inconclusive - "
                        "IP not added to blocklist"
                    )

                    providers = result.get("providers", {})

                    for provider_result in providers.values():
                        if provider_result.get("status") == "error":
                            print(
                                f"   {provider_result.get('provider')}: "
                                f"{provider_result.get('error')}"
                            )

            except Exception as exc:

                print(f"⚠️ OPSWAT error: {exc}")

            # 6. Wait before checking the next new IP.
            await asyncio.sleep(PEER_REQUEST_INTERVAL)

    # 7. Save newly detected dangerous peers.
    danger_path = Path(danger_file)
    danger_path.parent.mkdir(parents=True, exist_ok=True)

    danger_path.write_text(
        json.dumps(danger_peers, indent=4),
        encoding="utf-8"
    )

    print(
        f"[OPSWAT] Saved {len(danger_peers)} "
        f"dangerous peers to {danger_path}"
    )

    return danger_peers
# ============================================================
# RESULTS LOGGING
# ============================================================

def save_result(result):

    existing = []

    if RESULT_FILE.exists():

        try:
            existing = json.loads(
                RESULT_FILE.read_text(encoding="utf-8")
            )

            if not isinstance(existing, list):
                existing = []

        except (json.JSONDecodeError, OSError):
            existing = []

    result["recorded_at"] = int(time.time())

    existing.append(result)

    RESULT_FILE.write_text(
        json.dumps(existing, indent=2, default=str),
        encoding="utf-8"
    )


# ============================================================
# STANDALONE TEST / TORRENT PIPELINE
# ============================================================

async def _standalone_test(
    file_path: str | None = None,
    private_processing: bool = False
):

    if not OPSWAT_API_KEY and not FILESCAN_API_KEY:
        raise RuntimeError(
            "Configure OPSWAT_API_KEY and/or FILESCAN_API_KEY"
        )

    if db is None:
        raise RuntimeError("Local MongoDB is not connected")

    ensure_blocklists()

    print("[SCANNERS] OPSWAT integration initialized")
    print("[MongoDB] Local OSWT database active")

    print(
        f"[MongoDB] Loaded {len(KNOWN_BAD_DOMAINS)} domains "
        f"and {len(KNOWN_BAD_IPS)} IPs"
    )

    print(
        f"[Providers] MetaDefender: "
        f"{'enabled' if OPSWAT_API_KEY else 'disabled'}"
    )

    print(
        f"[Providers] FileScan.io: "
        f"{'enabled' if FILESCAN_API_KEY else 'disabled'}"
    )

    # Individual file scan when a path is supplied.
    if file_path:

        async with aiohttp.ClientSession() as session:

            result = await scan_file_both(
                file_path,
                session,
                private_processing=private_processing
            )

            save_result(result)

            print(
                json.dumps(
                    result,
                    indent=2,
                    default=str
                )
            )

        return

    # 1. Torrent cleaning.
    print(f"\n[OPSWAT] Torrent directory: {TORRENT_DIR}")

    torrent_results = await clean_torrents_opswat(
        TORRENT_DIR
    )

    if not torrent_results:

        print("[OPSWAT] No torrent files processed.")

    else:

        print(
            f"\n[OPSWAT] Finished processing "
            f"{len(torrent_results)} torrent files."
        )

    # 2. Scan new peer IPs.
    print("\n[OPSWAT] Starting peer IP scan...")

    danger = await scan_peers_opswat()

    print(
        f"[OPSWAT] Peer scan finished. "
        f"New dangerous IPs: {len(danger)}"
    )

# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    import sys

    PRIVATE_PROCESSING = False

    connect_mongodb()

    file_path = sys.argv[1] if len(sys.argv) > 1 else None

    try:
        asyncio.run(
            _standalone_test(
                file_path,
                private_processing=PRIVATE_PROCESSING
            )
        )
    finally:
        if client is not None:
            client.close()
# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    import sys

    PRIVATE_PROCESSING = False

    connect_mongodb()

    file_path = (
        sys.argv[1]
        if len(sys.argv) > 1
        else None
    )

    try:
        asyncio.run(
            _standalone_test(
                file_path,
                private_processing=PRIVATE_PROCESSING
            )
        )

    finally:
        if client is not None:
            client.close()