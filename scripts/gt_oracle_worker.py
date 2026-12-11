"""Worker oracle (chay TRONG container lab): thuc hien ke hoach GET, KHONG theo redirect, ghi ket qua + so request.

    python gt_oracle_worker.py plan.json result.json
plan: {"requests": [{"rid","scheme","connect","port","path","host","want_body", "headers" (tuy chon, GT v3)}]}
"""
import json, sys, time

sys.path.insert(0, "/w")
from labhttp import BODY_CAP, fetch  # noqa: E402

plan = json.load(open(sys.argv[1], encoding="utf-8"))
out, n = {}, 0
t0 = time.monotonic()
for r in plan["requests"]:
    res = fetch(r["scheme"], r["connect"], int(r["port"]), r["path"], r.get("host"), headers=r.get("headers"),
                head=BODY_CAP)                 # MOI request cung tran (truoc: 4 KiB tru ung vien liet ke)
    n += 1
    out[r["rid"]] = res
json.dump({"results": out, "requests": n, "seconds": round(time.monotonic() - t0, 1)},
          open(sys.argv[2], "w", encoding="utf-8"))
print(json.dumps({"requests": n}))
