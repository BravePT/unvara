"""Pydantic request/response models."""

from pydantic import BaseModel


class RamInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class DiskInfo(BaseModel):
    used_gb: float
    total_gb: float
    percent: float


class NodeStatus(BaseModel):
    ip: str
    status: str


class ClusterInfo(BaseModel):
    nodes: list[NodeStatus]


class WgPeerRequest(BaseModel):
    node_name:     str
    node_ip:       str
    wg_ip:         str
    wg_public_key: str


class NodeInfo(BaseModel):
    node_name: str
    hostname: str
    ip: str
    os: str
    arch: str
    uptime: str
    cpu_percent: float
    load_avg_1m: float = 0.0
    ram: RamInfo
    disk: DiskInfo
    role: str
    version: str = "unknown"
    sparkline: list[dict] = []
    docker_installed: bool = False
    docker_version: str | None = None
    container_count: int = 0


class SshKeySyncRequest(BaseModel):
    keys: list[dict]
