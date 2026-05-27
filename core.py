"""
core.py
-------
Shared configuration, authentication, and HTTP session helpers.
All collectors import from here — credentials are never hardcoded.
"""

import os
import logging
import datetime
import ipaddress
import requests
from requests.auth import HTTPBasicAuth
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib3 import disable_warnings
from urllib3.exceptions import InsecureRequestWarning
from dotenv import load_dotenv

disable_warnings(InsecureRequestWarning)
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# ── Wazuh / OpenSearch ────────────────────────────────────────────────────────
WAZUH_BASE_URL    = os.getenv("WAZUH_BASE_URL",    "https://wazuh.lab.local:9200")
WAZUH_MANAGER_URL = os.getenv("WAZUH_MANAGER_URL", "https://wazuh.lab.local:55000")
WAZUH_USER        = os.getenv("WAZUH_USER",        "admin")
WAZUH_PASS        = os.getenv("WAZUH_PASS",        "changeme")
WAZUH_AUTH        = HTTPBasicAuth(WAZUH_USER, WAZUH_PASS)

# ── OpenVAS remote host ───────────────────────────────────────────────────────
OPENVAS_HOST      = os.getenv("OPENVAS_HOST",      "openvas.lab.local")
OPENVAS_SSH_USER  = os.getenv("OPENVAS_SSH_USER",  "scanner")
OPENVAS_SSH_KEY   = os.getenv("OPENVAS_SSH_KEY",   "~/.ssh/id_rsa")
OPENVAS_SCRIPT    = os.getenv("OPENVAS_SCRIPT",    "/opt/openvas/gvm_pipeline.py")
OPENVAS_REMOTE_DIR = os.getenv("OPENVAS_REMOTE_DIR", "/opt/openvas/reports")

# ── Output paths ──────────────────────────────────────────────────────────────
RESULTS_DIR       = os.getenv("RESULTS_DIR", "results")

# ── Network segments (used for asset classification) ─────────────────────────
NETWORK_SEGMENTS: dict[str, str] = {
    segment.split(":")[0]: segment.split(":")[1]
    for segment in os.getenv(
        "NETWORK_SEGMENTS",
        "MGMT:10.1.2.0/28,WORKSTATIONS:172.21.8.0/24,SERVERS:172.21.9.0/25,INFRA-SEC:172.21.10.0/25",
    ).split(",")
    if ":" in segment
}


# ── Helpers ───────────────────────────────────────────────────────────────────
def get_network_segment(ip: str) -> str:
    """Classify an IP address into a named network segment."""
    if not ip or ip in ("unknown", ""):
        return "Unknown"
    try:
        ip_obj = ipaddress.ip_address(ip)
        for name, cidr in NETWORK_SEGMENTS.items():
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return name
        return "Other"
    except ValueError:
        return "Invalid IP"


def http_session(retries: int = 5, backoff: float = 2.0) -> requests.Session:
    """
    Return a requests.Session with automatic retry and exponential backoff.
    Retries on: 429, 500, 502, 503, 504.
    """
    session = requests.Session()
    retry = Retry(
        total=retries,
        backoff_factor=backoff,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def today_str(fmt: str = "%Y-%m-%d") -> str:
    return datetime.datetime.now().strftime(fmt)


def month_str(fmt: str = "%m-%Y") -> str:
    return datetime.datetime.now().strftime(fmt)


def first_day_of_month(fmt: str = "%Y-%m-%d") -> str:
    today = datetime.datetime.today()
    return today.replace(day=1).strftime(fmt)
