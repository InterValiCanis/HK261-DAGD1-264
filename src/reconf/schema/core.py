from enum import Enum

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


