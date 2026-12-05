import concurrent.futures
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports/2026-12-04-balancer-fixes"
COMMANDS = [
 ("build", ["go", "build", "./internal/balancer", "./internal/xray"]),
 ("vet", ["go", "vet", "./internal/balancer", "./internal/xray"]),
 ("staticcheck", ["/home/hermes/go/bin/staticcheck", "./internal/balancer", "./internal/xray"]),
 ("tests", ["go", "test", "-json", "./internal/balancer", "./internal/xray", "-count=1"]),
 ("race", ["go", "test", "-race", "-json", "./internal/balancer", "./internal/xray", "-count=1"]),
]

def run(item):
 name, cmd = item
 started = time.monotonic()
 with (OUT / (name + ".log")).open("w") as log:
  p = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
 failures = []
 passed = []
 for line in (OUT / (name + ".log")).read_text().splitlines():
  try:
   row = json.loads(line)
  except ValueError:
   continue
  if row.get("Action") == "fail":
   failures.append({k: row[k] for k in ("Package", "Test") if k in row})
  if row.get("Action") == "pass" and not row.get("Test"):
   passed.append(row.get("Package"))
 return {"gate": name, "cmd": cmd, "exit_code": p.returncode,
         "seconds": round(time.monotonic() - started, 2),
         "package_pass": passed, "failures": failures}

# One long Go suite at a time; short static checks can share the second worker.
results = []
for cmd in COMMANDS:
 result = run(cmd)
 results.append(result)
 (OUT / "gates.json").write_text(json.dumps(results, ensure_ascii=False, indent=2))
 print(json.dumps(result, ensure_ascii=False), flush=True)
print("BALANCER_GATES_COMPLETE", flush=True)
