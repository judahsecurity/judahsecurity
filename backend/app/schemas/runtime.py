"""Runtime agent report, schema version 1 (docs/RUNTIME_AGENT.md).

Lists over their cap are rejected, never truncated: a cut list would read as
a complete one and turn missing entries into "not running".
"""

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

MAX_PACKAGES = 50_000
MAX_PROCESSES = 5_000
MAX_LIBRARIES = 20_000
MAX_LISTENERS = 5_000
MAX_CONNECTIONS = 10_000

Str255 = Field(default=None, max_length=255)


class RuntimeAgentInfo(BaseModel):
    version: str = Field(..., max_length=50)
    mode: Literal["ebpf", "proc"]


class RuntimeHostInfo(BaseModel):
    host_id: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    hostname: Optional[str] = Str255
    ips: List[str] = Field(default_factory=list, max_length=256)
    cloud_instance_id: Optional[str] = Str255
    falcon_aid: Optional[str] = Str255
    os: Optional[str] = Str255
    kernel: Optional[str] = Str255


class RuntimeWindow(BaseModel):
    started_at: datetime
    ended_at: datetime
    continuous_since: Optional[datetime] = None
    lost_events: int = Field(default=0, ge=0)


class PackageRef(BaseModel):
    manager: str = Field(..., max_length=20)
    name: str = Field(..., min_length=1, max_length=255)
    version: Optional[str] = Field(default=None, max_length=255)


class RuntimePackage(PackageRef):
    container_id: Optional[str] = Field(default=None, max_length=128)
    has_native_code: Optional[bool] = None


class RuntimeProcess(BaseModel):
    key: str = Field(..., max_length=80)
    exe: str = Field(..., max_length=4096)
    container_id: Optional[str] = Field(default=None, max_length=128)
    package: Optional[PackageRef] = None
    running: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class RuntimeLibrary(BaseModel):
    path: str = Field(..., max_length=4096)
    container_id: Optional[str] = Field(default=None, max_length=128)
    package: Optional[PackageRef] = None
    process_keys: List[str] = Field(default_factory=list, max_length=MAX_PROCESSES)
    running: bool = False
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class RuntimeListener(BaseModel):
    protocol: Literal["tcp", "udp"]
    address: str = Field(..., max_length=64)
    port: int = Field(..., ge=0, le=65535)
    process_key: Optional[str] = Field(default=None, max_length=80)


class RuntimeConnection(BaseModel):
    protocol: Literal["tcp", "udp"]
    remote_ip: str = Field(..., max_length=64)
    remote_port: int = Field(..., ge=0, le=65535)
    process_key: Optional[str] = Field(default=None, max_length=80)
    count: int = Field(default=1, ge=1)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class RuntimeReport(BaseModel):
    schema_version: Literal[1]
    agent: RuntimeAgentInfo
    host: RuntimeHostInfo
    window: RuntimeWindow
    packages: List[RuntimePackage] = Field(default_factory=list, max_length=MAX_PACKAGES)
    processes: List[RuntimeProcess] = Field(default_factory=list, max_length=MAX_PROCESSES)
    libraries: List[RuntimeLibrary] = Field(default_factory=list, max_length=MAX_LIBRARIES)
    listeners: List[RuntimeListener] = Field(default_factory=list, max_length=MAX_LISTENERS)
    connections: List[RuntimeConnection] = Field(default_factory=list, max_length=MAX_CONNECTIONS)
