"""
orchestrator.py
---------------
Pipeline entry point. Executes the three collection stages in order:

  1. OpenVAS  — SSH into the scanner host, trigger GVM export, SCP the report
  2. Wazuh VM — Query Wazuh OpenSearch for agent vulnerabilities (CVE-based)
  3. Wazuh SCA — Query Wazuh Manager API for Security Configuration Assessment results

Each stage is independent: a failure in one is logged but does not abort the rest.

Usage:
    python orchestrator.py                  # run all stages
    python orchestrator.py --only openvas   # run only OpenVAS collection
    python orchestrator.py --only wazuh-vm  # run only Wazuh vulnerability collection
    python orchestrator.py --only wazuh-sca # run only Wazuh SCA collection
"""

import sys
import logging
import datetime
import paramiko
import subprocess
from pathlib import Path
from core import (
    OPENVAS_HOST, OPENVAS_SSH_USER, OPENVAS_SSH_KEY,
    OPENVAS_SCRIPT, OPENVAS_REMOTE_DIR, RESULTS_DIR,
    month_str,
)

logger = logging.getLogger(__name__)


# ── Stage 1: OpenVAS via SSH + SCP ───────────────────────────────────────────
def collect_openvas() -> bool:
    """
    SSH into the OpenVAS host, trigger the GVM export script,
    and SCP the resulting report to the local results directory.

    Returns True on success, False on failure.
    """
    remote_file  = f"{OPENVAS_REMOTE_DIR}/OpenVAS_{month_str()}.txt"
    local_file   = f"{RESULTS_DIR}/OpenVAS_{month_str()}.txt"

    Path(RESULTS_DIR).mkdir(parents=True, exist_ok=True)

    logger.info(f"Connecting to OpenVAS host: {OPENVAS_HOST}")
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        ssh.connect(
            hostname=OPENVAS_HOST,
            username=OPENVAS_SSH_USER,
            key_filename=OPENVAS_SSH_KEY,   # prefer key auth over password
        )
        logger.info(f"Running remote export script: {OPENVAS_SCRIPT}")
        _, stdout, stderr = ssh.exec_command(f"python3 {OPENVAS_SCRIPT}")

        output     = stdout.read().decode()
        errors     = stderr.read().decode()
        exit_code  = stdout.channel.recv_exit_status()

        if output:
            logger.info(f"Remote stdout:\n{output.strip()}")
        if errors:
            logger.warning(f"Remote stderr:\n{errors.strip()}")

        if exit_code != 0:
            logger.error(f"Remote script exited with code {exit_code}. Aborting SCP.")
            return False

        logger.info(f"Downloading report via SFTP: {remote_file} → {local_file}")
        sftp = ssh.open_sftp()
        sftp.get(remote_file, local_file)
        sftp.close()
        logger.info("OpenVAS report downloaded successfully.")
        return True

    except Exception as e:
        logger.error(f"OpenVAS collection failed: {e}")
        return False

    finally:
        ssh.close()


# ── Stage 2 & 3: Wazuh collectors (subprocess) ───────────────────────────────
def run_collector(script_name: str, label: str) -> bool:
    """
    Run a collector script as a subprocess.

    Args:
        script_name: filename inside collectors/ directory
        label:       human-readable name for logging

    Returns True on success, False on failure.
    """
    script_path = f"collectors/{script_name}"
    logger.info(f"Running collector: {label} ({script_path})")

    try:
        subprocess.run(
            ["python", script_path],
            check=True,
        )
        logger.info(f"Collector completed: {label}")
        return True
    except subprocess.CalledProcessError as e:
        logger.error(f"Collector failed: {label} — exit code {e.returncode}")
        return False
    except Exception as e:
        logger.error(f"Collector error: {label} — {e}")
        return False


# ── Main ──────────────────────────────────────────────────────────────────────
STAGES = {
    "openvas":   ("openvas",   lambda: collect_openvas()),
    "wazuh-vm":  ("wazuh-vm",  lambda: run_collector("vuln_wazuh.py",  "Wazuh — Agent Vulnerabilities (CVE)")),
    "wazuh-sca": ("wazuh-sca", lambda: run_collector("sca_wazuh.py",   "Wazuh — Security Configuration Assessment")),
}


def main():
    args      = sys.argv[1:]
    only_flag = args[args.index("--only") + 1] if "--only" in args and args.index("--only") + 1 < len(args) else None

    print(f"\n{'='*60}")
    print(f"  Vulnerability Collection Pipeline")
    print(f"  {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    results = {}
    for key, (label, fn) in STAGES.items():
        if only_flag and key != only_flag:
            continue
        print(f"[→] Stage: {key}")
        results[key] = fn()
        status = "✔" if results[key] else "✖"
        print(f"[{status}] {key} {'completed' if results[key] else 'FAILED'}\n")

    print("─" * 60)
    print("Pipeline summary:")
    for key, ok in results.items():
        print(f"  {'✔' if ok else '✖'}  {key}")
    print()


if __name__ == "__main__":
    main()
