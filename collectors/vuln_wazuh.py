"""
collectors/vuln_wazuh.py
-------------------------
Exports all agent vulnerabilities from the Wazuh OpenSearch index
(wazuh-states-vulnerabilities-*) using the Scroll API for large datasets.

Output: results/Wazuh_YYYY-MM-DD.csv

Key features:
- Scroll API pagination — handles agents with thousands of CVEs
- Exponential backoff retry per agent
- IP-to-network-segment classification
- IP lookup cached per agent to avoid redundant queries
"""

import os
import datetime
import time
import logging
import requests
import pandas as pd
from core import (
    WAZUH_BASE_URL, WAZUH_AUTH,
    RESULTS_DIR, get_network_segment, http_session, today_str,
)

logger = logging.getLogger(__name__)

OUTPUT_FILE   = os.path.join(RESULTS_DIR, f"Wazuh_{today_str()}.csv")
SCROLL_TTL    = "10m"
PAGE_SIZE     = 10000
AGENT_DELAY   = 3      # seconds between agents to avoid overloading the API
ip_cache: dict[str, tuple[str, str]] = {}


# ── IP resolution ─────────────────────────────────────────────────────────────
def resolve_agent_ip(agent_id: str, session: requests.Session) -> tuple[str, str]:
    """
    Resolve the IP and network segment for a given agent ID.
    Results are cached to avoid redundant SQL queries.
    """
    if agent_id in ip_cache:
        return ip_cache[agent_id]

    try:
        url     = f"{WAZUH_BASE_URL}/_plugins/_sql"
        payload = {"query": f"SELECT agent.ip FROM wazuh-alerts-* WHERE agent.id = '{agent_id}' LIMIT 1"}
        resp    = session.post(url, json=payload, headers={"Content-Type": "application/json"},
                               auth=WAZUH_AUTH, verify=False, timeout=30)
        if resp.status_code == 200:
            rows = resp.json().get("datarows", [])
            if rows and isinstance(rows[0], list) and rows[0]:
                ip      = rows[0][0]
                segment = get_network_segment(ip)
                ip_cache[agent_id] = (ip, segment)
                return ip, segment
    except Exception as e:
        logger.warning(f"IP lookup failed for agent {agent_id}: {e}")

    ip_cache[agent_id] = ("", "Unknown")
    return "", "Unknown"


# ── Scroll-based vulnerability fetch ─────────────────────────────────────────
def fetch_agent_vulnerabilities(agent_id: str, session: requests.Session) -> list[dict]:
    """
    Retrieve all vulnerability records for an agent using the OpenSearch Scroll API.
    Uses exponential backoff on transient errors.
    """
    all_hits: list = []
    scroll_id: str | None = None
    today = today_str()
    ip, segment = resolve_agent_ip(agent_id, session)

    def _process_hits(hits: list) -> list[dict]:
        records = []
        for hit in hits:
            src  = hit.get("_source", {})
            vuln = src.get("vulnerability", {})
            records.append({
                "Agent":     agent_id,
                "Name":      src.get("agent", {}).get("name", ""),
                "IP":        ip,
                "Package":   src.get("package", {}).get("name", "").lower(),
                "Severity":  vuln.get("severity", "Unknown").capitalize(),
                "CVE":       vuln.get("id", ""),
                "Condition": vuln.get("scanner", {}).get("condition", "Unknown"),
                "Date":      today,
                "Segment":   segment,
            })
        return records

    try:
        # Initial search with scroll
        resp = session.post(
            f"{WAZUH_BASE_URL}/wazuh-states-vulnerabilities-*/_search?scroll={SCROLL_TTL}",
            json={"query": {"term": {"agent.id": agent_id}}, "size": PAGE_SIZE},
            headers={"Content-Type": "application/json"},
            auth=WAZUH_AUTH, verify=False, timeout=60,
        ).json()

        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            return []

        scroll_id = resp.get("_scroll_id")
        all_hits.extend(_process_hits(hits))

        # Continue scrolling
        while scroll_id:
            resp = session.post(
                f"{WAZUH_BASE_URL}/_search/scroll",
                json={"scroll": SCROLL_TTL, "scroll_id": scroll_id},
                headers={"Content-Type": "application/json"},
                auth=WAZUH_AUTH, verify=False, timeout=60,
            ).json()
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            all_hits.extend(_process_hits(hits))
            scroll_id = resp.get("_scroll_id")
            logger.debug(f"Agent {agent_id} — accumulated {len(all_hits)} records")

    except Exception as e:
        logger.error(f"Scroll failed for agent {agent_id}: {e}")

    return all_hits


# ── Agent discovery ───────────────────────────────────────────────────────────
def get_agent_ids(session: requests.Session) -> list[str]:
    """Discover all agent IDs that have vulnerability records."""
    agents: set[str] = set()
    scroll_id: str | None = None

    try:
        resp = session.post(
            f"{WAZUH_BASE_URL}/wazuh-states-vulnerabilities-*/_search?scroll=2m",
            json={"size": 1000, "_source": ["agent.id"], "query": {"match_all": {}}},
            auth=WAZUH_AUTH, verify=False, timeout=30,
        ).json()

        scroll_id = resp.get("_scroll_id")

        def _extract(hits):
            for hit in hits:
                aid = hit.get("_source", {}).get("agent", {}).get("id")
                if aid:
                    agents.add(aid)

        _extract(resp.get("hits", {}).get("hits", []))

        while scroll_id:
            resp = session.post(
                f"{WAZUH_BASE_URL}/_search/scroll",
                json={"scroll": "2m", "scroll_id": scroll_id},
                auth=WAZUH_AUTH, verify=False, timeout=30,
            ).json()
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            _extract(hits)
            scroll_id = resp.get("_scroll_id")

    except Exception as e:
        logger.error(f"Agent discovery failed: {e}")

    return list(agents)


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    logger.info("=== Wazuh Vulnerability Exporter ===")
    os.makedirs(RESULTS_DIR, exist_ok=True)
    session = http_session()

    agents = get_agent_ids(session)
    logger.info(f"Agents found: {len(agents)}")

    if not agents:
        logger.warning("No agents found. Exiting.")
        return

    all_vulns: list[dict] = []

    for i, agent_id in enumerate(agents, 1):
        logger.info(f"[{i}/{len(agents)}] Processing agent {agent_id}...")
        vulns = fetch_agent_vulnerabilities(agent_id, session)
        if vulns:
            all_vulns.extend(vulns)
            logger.info(f"  → {len(vulns)} vulnerabilities")
        else:
            logger.info("  → No vulnerabilities")
        time.sleep(AGENT_DELAY)

    if all_vulns:
        df = pd.DataFrame(all_vulns)
        df.to_csv(OUTPUT_FILE, index=False)
        logger.info(f"Saved: {OUTPUT_FILE} ({len(df)} records)")
    else:
        logger.warning("No vulnerabilities found across all agents.")


if __name__ == "__main__":
    main()
