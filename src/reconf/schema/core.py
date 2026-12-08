import hashlib
import json

from enum import Enum
from dataclasses import dataclass, field
from datetime import datetime, timezone



class FactType(str, Enum):
    DOMAIN_DNS = "domain_dns"
    IP = "ip"
    SERVICE = "service"
    TECHNOLOGY = "technology"
    ENDPOINT = "endpoint"
    EXPOSURE = "exposure"

class EvidenceState(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    CONFLICTING = "conflicting"
    STALE = "stale"

def fact_id(ftype: "FactType", value: str) -> str:
    raw = f"{ftype.value}|{value}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

def _now() -> datetime:
    return datetime.now(timezone.utc)

@dataclass
class Fact:
    type: FactType
    value: str
    attributes: dict = field(default_factory=dict)
    confidence: float = 1.0
    state: EvidenceState = EvidenceState.OBSERVED
    provenance: list[str] = field(default_factory=list)
    id: str = ""
    first_seen: datetime = field(default_factory=_now)
    last_seen: datetime = field(default_factory=_now)

    def __post_init__(self):
        if self.confidence < 0 or self.confidence > 1:
            raise ValueError(f"confidence phải trong [0,1], fact {self.type.value}:{self.value} nhận {self.confidence}")
        if self.id == "":
            self.id = fact_id(self.type,self.value)

    @property
    def key(self) -> tuple:
        return (self.type.value, self.value)

@dataclass
class CostVector:
    requests: int = 0
    bytes_: int = 0
    wall_ms: int = 0
    cpu_ms: int = 0
    mem_mb: float = 0.0
    # alerts: khóa "rule|severity" : số lần
    alerts: dict[str, int] = field(default_factory=dict)
    # responses: lop ket qua "2xx"/"3xx"/"403"/"429"/"timeout"/"error"/... : so lan
    responses: dict[str, int] = field(default_factory=dict)

    def merge(self, other: "CostVector") -> "CostVector":
        requests = self.requests + other.requests
        bytes_ = self.bytes_ + other.bytes_
        wall_ms = self.wall_ms + other.wall_ms
        cpu_ms = self.cpu_ms + other.cpu_ms
        mem_mb = self.mem_mb + other.mem_mb
        alerts = {}
        for k, v in self.alerts.items():
            alerts[k] = alerts.get(k,0) + v
        for k, v in other.alerts.items():
            alerts[k] = alerts.get(k,0) + v
        responses = dict(self.responses)
        for k, v in other.responses.items():
            responses[k] = responses.get(k,0) + v
        return CostVector(requests,bytes_,wall_ms,cpu_ms,mem_mb,alerts,responses)
    
    @property
    def total_alerts(self) -> int:
        return sum(self.alerts.values())   
    
@dataclass
class Observation:
    action_id: str
    source: str
    raw_ref: str
    raw_hash: str
    id: str = ""
    timestamp: datetime = field(default_factory=_now)
    status: str = "ok"   # "degraded" khi tool timeout/loi -> rong KHONG co nghia la "khong co gi"
    candidates: list = field(default_factory=list)   # Location 3xx chua truy cap; can action moi qua Gateway

    def __post_init__(self):
        if self.id == "":
            raw = self.action_id + self.source + self.raw_hash + self.timestamp.isoformat()
            self.id =  hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class Action:
    name: str
    adapter: str
    target: str
    params: dict = field(default_factory=dict)
    preconditions: list = field(default_factory=list)
    expected_evidence: list = field(default_factory=list)
    timeout_s: int = 60
    retry: int = 0
    side_effects: str = "none"
    tool_digest: str = ""
    id: str = ""

    def __post_init__(self):
        if self.id == "":
            raw = self.name + self.adapter + self.target + json.dumps(self.params, sort_keys=True)
            self.id =  hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]