"""Heartbeat checks for known BaseHub nodes."""

import logging
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT: float = 2.0
MAX_WORKERS: int = 16

_executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)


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
    nodes: list[dict],
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, str]:
    """Check reachability of a list of BaseHub nodes on a given port.

    Each node dict must have an "ip" key and optionally a "wg_ip" key.
    If wg_ip is present and non-empty it is used for the TCP check so
    traffic stays inside the WireGuard tunnel. Falls back to public ip.

    Args:
        nodes:   List of node dicts with at minimum {"ip": "..."}.
        port:    Port to attempt a TCP connection on.
        timeout: Per-node connect timeout in seconds.

    Returns:
        Dict mapping each node's public ip to "alive" or "unreachable".
    """
    if not nodes:
        return {}

    futures = {}
    for node in nodes:
        public_ip = node.get("ip", "")
        check_ip  = node.get("wg_ip") or public_ip
        if not isinstance(check_ip, str) or not check_ip.strip():
            continue
        future = _executor.submit(_check_node, check_ip, port, timeout)
        # key the result back to public_ip so callers always get public IPs
        futures[future] = public_ip

    results: dict[str, str] = {}
    for future in as_completed(futures):
        public_ip = futures[future]
        _, state  = future.result()
        results[public_ip] = state
    return results


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    test_port  = int(sys.argv[1]) if len(sys.argv) > 1 else 7700
    test_nodes = [{"ip": ip} for ip in (sys.argv[2:] if len(sys.argv) > 2 else ["127.0.0.1"])]

    print(f"Checking {[n['ip'] for n in test_nodes]} on port {test_port}...")
    results = check_nodes(test_nodes, test_port)
    for ip, state in results.items():
        print(f"  {ip}  →  {state}")
