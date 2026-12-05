import json
from pathlib import Path
import subprocess
import time

ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
commands=[
 ('combined-vet',['go','vet','./...']),
 ('combined-staticcheck',['/home/hermes/go/bin/staticcheck','./...']),
 ('combined-tests',['go','test','-json','./...','-count=1','-timeout=300s']),
 ('combined-race',['go','test','-race','-json','./...','-count=1','-timeout=300s']),
]
results=[]
for name,cmd in commands:
 start=time.monotonic()
 with (OUT/(name+'.log')).open('w') as log:
  proc=subprocess.run(cmd,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
 rows=[]
 for line in (OUT/(name+'.log')).read_text().splitlines():
  try:rows.append(json.loads(line))
  except ValueError:pass
 result={'gate':name,'cmd':cmd,'exit_code':proc.returncode,'seconds':round(time.monotonic()-start,2),
  'failures':[{k:r[k] for k in ('Package','Test') if k in r} for r in rows if r.get('Action')=='fail'],
  'package_pass':[r['Package'] for r in rows if r.get('Action')=='pass' and not r.get('Test')],
  'top_level_passes':sum(r.get('Action')=='pass' and bool(r.get('Test')) and '/' not in r['Test'] for r in rows)}
 results.append(result)
 (OUT/'combined-gates.json').write_text(json.dumps(results,indent=2))
 print(json.dumps(result),flush=True)
print('R11_COMBINED_GATES_COMPLETE',flush=True)
