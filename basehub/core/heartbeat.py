"""Heartbeat checks for known BaseHub nodes."""

import logging
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT: float = 2.0
MAX_WORKERS: int = 16


def _check_node(node_ip: str, node_port: int, timeout: float) -> tuple[str, str]:
    if not isinstance(node_ip, str) or not node_ip.strip():
        logger.warning(f"Skipping invalid node_ip value: {node_ip!r}")
        return node_ip, "invalid"
    try:
        with socket.create_connection((node_ip, node_port), timeout=timeout):
            logger.debug(f"Node {node_ip}:{node_port} is alive")
            return node_ip, "alive"
    except OSError as exc:
        logger.debug(f"Node {node_ip}:{node_port} is unreachable: {exc}")
        return node_ip, "unreachable"


def check_nodes(
    node_ips: list[str],
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, str]:
    """Check reachability of a list of BaseHub nodes on a given port.

    Args:
        node_ips: IP addresses to check.
        port:     Port to attempt a TCP connection on.
        timeout:  Per-node connect timeout in seconds.

    Returns:
        Dict mapping each IP to "alive" or "unreachable".
    """
    if not node_ips:
        return {}

    workers = min(len(node_ips), MAX_WORKERS)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(_check_node, ip, port, timeout): ip
            for ip in node_ips
        }
        return {ip: state for ip, state in (f.result() for f in as_completed(futures))}


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    test_port = int(sys.argv[1]) if len(sys.argv) > 1 else 7700
    test_ips = sys.argv[2:] if len(sys.argv) > 2 else ["127.0.0.1"]

    print(f"Checking {test_ips} on port {test_port}...")
    results = check_nodes(test_ips, test_port)
    for ip, state in results.items():
        print(f"  {ip}  →  {state}")
