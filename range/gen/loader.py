import yaml

class SpecError(Exception):
    """Lỗi spec không hợp lệ"""
    pass

def load_spec(path: str) -> dict:
    with open(path,"r", encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    validate_spec(spec)
    return spec

def validate_spec(spec: dict) -> None:
    allowed_quirks = ["wildcard_dns", "soft_404", "rate_limit_rpm"]
    key = ["name", "ip", "services"]
    svc_key = ["port", "proto", "tech"]


    if not isinstance(spec,dict):
        raise SpecError("Spec không phải dict")
    if "topology" not in spec or "network" not in spec or "domains" not in spec:
        raise SpecError("Spec thiếu khóa topology hoặc network hoặc domains")
    if not isinstance(spec["domains"],list):
        raise SpecError("spec[\"domains\"] không phải list")
    for di, domain in enumerate(spec["domains"]):
        if "name" not in domain or "subdomains" not in domain or not isinstance(domain["subdomains"],list):
            raise SpecError(f"domain['{di}'] thiếu khóa hoặc không phải là list")
        for si, subdomain in enumerate(domain["subdomains"]):
            for k in key:
                if k not in subdomain:
                    raise SpecError(f"subdomain[domain[{di}].subdomain[{si}]] thiếu khoá '{k}'")
            for vi, svc in enumerate(subdomain["services"]):
                for k in svc_key:
                    if k not in svc:
                        raise SpecError(f"service[domain[{di}].subdomain[{si}].service[{vi}]] thiếu khoá '{k}'")
                if "endpoints" in svc and not isinstance(svc["endpoints"], list):
                    raise SpecError(f"service[domain[{di}].subdomain[{si}].service[{vi}]] endpoints không phải list")
    unknown = set(spec["quirks"]) - set(allowed_quirks)
    if unknown:
        raise SpecError(f"Quirk lạ: {sorted(unknown)}")
