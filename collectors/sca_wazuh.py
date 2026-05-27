"""
collectors/sca_wazuh.py
------------------------
Exports Security Configuration Assessment (SCA) results for all agents
via the Wazuh Manager REST API.

For each agent:
  1. Discover available SCA policies
  2. Fetch all policy checks
  3. Enrich with agent metadata (IP, network segment)

Output: results/sca_YYYY-MM-DD.csv

Key features:
- JWT token authentication with auto-renewal every 10 minutes
- Exponential backoff retry per agent and per policy check
- Network segment classification per agent IP
"""

import os
import datetime
import time
import logging
import requests
import pandas as pd
from core import (
    WAZUH_MANAGER_URL, WAZUH_USER, WAZUH_PASS,
    RESULTS_DIR, get_network_segment, http_session,
    first_day_of_month, today_str,
)

logger = logging.getLogger(__name__)

OUTPUT_FILE    = os.path.join(RESULTS_DIR, f"sca_{today_str()}.csv")
TOKEN_TTL      = 600   # seconds before renewing JWT
AGENT_DELAY    = 2     # seconds between agents


# ── Authentication ────────────────────────────────────────────────────────────
def get_token() -> str | None:
    """Authenticate against the Wazuh Manager API and return a JWT token."""
    url = f"{WAZUH_MANAGER_URL}/security/user/authenticate"
    try:
        resp = requests.get(url, auth=(WAZUH_USER, WAZUH_PASS), verify=False, timeout=30)
        if resp.status_code == 200:
            return resp.json()["data"]["token"]
        logger.error(f"Authentication failed: {resp.status_code}")
    except Exception as e:
        logger.error(f"Authentication error: {e}")
    return None


def refresh_token_if_needed(token: str, last_auth: datetime.datetime) -> tuple[str, datetime.datetime]:
    """Renew the JWT token if TOKEN_TTL seconds have elapsed."""
    if (datetime.datetime.now() - last_auth).seconds > TOKEN_TTL:
        logger.info("Renewing JWT token...")
        new_token = get_token()
        if new_token:
            return new_token, datetime.datetime.now()
    return token, last_auth


# ── Data fetching ─────────────────────────────────────────────────────────────
def fetch_sca_policies(agent_id: str, headers: dict, session: requests.Session) -> list:
    """Return the list of SCA policies available for an agent."""
    url = f"{WAZUH_MANAGER_URL}/sca/{agent_id}?limit=100000"
    for attempt in range(1, 6):
        try:
            resp = session.get(url, headers=headers, verify=False, timeout=30)
            resp.raise_for_status()
            return resp.json().get("data", {}).get("affected_items", [])
        except requests.RequestException as e:
            wait = 5 * (2 ** attempt)
            logger.warning(f"SCA policy fetch failed for agent {agent_id} (attempt {attempt}/5): {e}. Retrying in {wait}s")
            time.sleep(wait)
    logger.error(f"Could not fetch SCA policies for agent {agent_id} after 5 attempts.")
    return []


def fetch_policy_checks(agent_id: str, policy_id: str, headers: dict, session: requests.Session) -> list:
    """Return all checks for a given SCA policy and agent."""
    url = f"{WAZUH_MANAGER_URL}/sca/{agent_id}/checks/{policy_id}"
    for attempt in range(1, 4):
        try:
            resp = session.get(url, headers=headers, verify=False, timeout=30)
            resp.raise_for_status()
            return resp.json().get("data", {}).get("affected_items", [])
        except requests.RequestException as e:
            logger.warning(f"Policy check fetch failed ({policy_id} / agent {agent_id}, attempt {attempt}/3): {e}")
            time.sleep(5)
    logger.error(f"Could not fetch checks for policy {policy_id} / agent {agent_id}.")
    return []


CLEAN_FIELDS = ["rationale", "remediation", "description", "title",
                "result", "references", "reason", "file"]


def clean_check(check: dict, agent_id: str, agent_name: str,
                agent_ip: str, segment: str, date: str) -> dict:
    """Sanitize a policy check record and enrich with agent metadata."""
    # Remove noisy fields
    for field in ("compliance", "rules", "command", "directory"):
        check.pop(field, None)
    check["command"] = ""

    # Sanitize text fields
    for field in CLEAN_FIELDS:
        if field in check and isinstance(check[field], str):
            check[field] = (
                check[field]
                .replace(";", ".")
                .replace("|", "-")
                .replace("\n", ". ")
                .replace('"', "'")
            )

    check.update({
        "agent_id":   agent_id,
        "agent_name": agent_name,
        "agent_ip":   agent_ip,
        "date":       date,
        "segment":    segment,
    })
    return check


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    logger.info("=== Wazuh SCA Exporter ===")
    os.makedirs(RESULTS_DIR, exist_ok=True)

    token = get_token()
    if not token:
        logger.error("Could not obtain JWT token. Aborting.")
        return

    last_auth = datetime.datetime.now()
    session   = http_session()
    date      = first_day_of_month()
    all_checks: list[dict] = []

    # Discover agents
    headers  = {"Authorization": f"Bearer {token}"}
    resp     = session.get(f"{WAZUH_MANAGER_URL}/agents", headers=headers, verify=False, timeout=30)
    if resp.status_code != 200:
        logger.error(f"Failed to retrieve agent list: {resp.status_code}")
        return

    agents = resp.json().get("data", {}).get("affected_items", [])
    logger.info(f"Agents found: {len(agents)}")

    for agent in agents:
        token, last_auth = refresh_token_if_needed(token, last_auth)
        headers = {"Authorization": f"Bearer {token}"}

        agent_id   = agent.get("id")
        agent_name = agent.get("name")
        agent_ip   = agent.get("ip", "")
        segment    = get_network_segment(agent_ip)

        logger.info(f"Processing agent {agent_id} ({agent_name}) — {agent_ip} [{segment}]")
        time.sleep(AGENT_DELAY)

        policies = fetch_sca_policies(agent_id, headers, session)
        if not policies:
            continue

        policy_id = policies[0].get("policy_id")
        checks    = fetch_policy_checks(agent_id, policy_id, headers, session)

        for check in checks:
            cleaned = clean_check(check, agent_id, agent_name, agent_ip, segment, date)
            all_checks.append(cleaned)

    if not all_checks:
        logger.warning("No SCA checks collected.")
        return

    COLUMNS = [
        "title", "result", "id", "command", "condition",
        "description", "references", "rationale", "reason",
        "remediation", "policy_id", "agent_id", "agent_name",
        "agent_ip", "date", "file", "segment",
    ]

    df = pd.DataFrame(all_checks)
    # Keep only columns that exist in the data
    df = df[[c for c in COLUMNS if c in df.columns]]
    df.to_csv(OUTPUT_FILE, index=False, sep="|")
    logger.info(f"Saved: {OUTPUT_FILE} ({len(df)} records)")


if __name__ == "__main__":
    main()
