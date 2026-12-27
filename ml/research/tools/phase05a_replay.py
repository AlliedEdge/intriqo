import json,struct,time,subprocess,resource
from pathlib import Path
from intriqo_ml.research.dataset_qualification import _packets,stream_digest
from intriqo_ml.research.pilot_replay import ReceiptCollector,_audit_receipts
import argparse
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05a/replay_v3'));R=parser.parse_args().output
R.mkdir(exist_ok=False)
def pcap(path,rows,link):
 with path.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b23c4d,2,4,0,0,65535,link))
  for ns,data in rows:
   sec,nano=divmod(ns,10**9);f.write(struct.pack('<IIII',sec,nano,len(data),len(data)));f.write(data)
def udp(port):
 return struct.pack('!BBHHHBBH4s4s',69,0,28,0,0,64,17,0,b'\x0a\0\0\1',b'\x0a\0\0\2')+struct.pack('!HHHH',port,53,8,0)
rows=[(1400000000000000000+ns,udp(port)) for ns,port in [(0,1000),(250000123,1000),(2000000000,2000),(1500000000,3000),(3200000000,2000)]]
pcap(R/'fixture.pcap',rows,101);pcap(R/'chunk1.pcap',rows[:1],101);pcap(R/'chunk2.pcap',rows[1:],101)
real=[]
source=Path('/run/media/rayan/Workspace/08_Datasets/UNSW-NB15/pcap files/pcaps 22-1-2015/1.pcap')
for index,(ts,cap,orig,link,data,*_) in enumerate(_packets(source)):
 if index<1000: continue
 if not real: first=ts
 if ts-first>2 or len(real)>=20000: break
 if cap==orig: real.append((int(ts*10**9),data))
pcap(R/'bounded_january.pcap',real,113)
results={}
for name,mode,files,timeout in [('fixture_paced','paced',['fixture.pcap'],1),('fixture_virtual','virtual',['fixture.pcap'],1),('chunks_paced','paced',['chunk1.pcap','chunk2.pcap'],1),('chunks_virtual','virtual',['chunk1.pcap','chunk2.pcap'],1),('january_paced','paced',['bounded_january.pcap'],60),('january_virtual','virtual',['bounded_january.pcap'],60)]:
 out=R/name;out.mkdir();c=ReceiptCollector(out/'features.jsonl',out/'receipts.jsonl',run_id=name,capture={'capture_id':name,'capture_session_id':'phase05a','parent_group':'January-development' if name.startswith('january') else 'synthetic'},schema='v1');c.start()
 t=time.perf_counter(); before=resource.getrusage(resource.RUSAGE_CHILDREN)
 proc=subprocess.Popen(['/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05a/temporal_replay',mode,str(out),str(timeout),*[str(R/f) for f in files]],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);c.process=proc
 stdout,stderr=proc.communicate(timeout=30);c.finish(); elapsed=time.perf_counter()-t;after=resource.getrusage(resource.RUSAGE_CHILDREN)
 if proc.returncode: raise RuntimeError(stderr)
 results[name]={'seconds':elapsed,'counters':json.loads(stdout),'receipt_parity':_audit_receipts(out/'features.jsonl',out/'receipts.jsonl'),'collector_counts':dict(c.counts),'collector_error':c.error,'child_peak_rss_kib':after.ru_maxrss,'cpu_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime}
for a,b in [('fixture_paced','fixture_virtual'),('fixture_virtual','chunks_virtual'),('chunks_paced','chunks_virtual'),('january_paced','january_virtual')]:
 results[a+'__'+b]={f:stream_digest(R/a/f,'sha256')==stream_digest(R/b/f,'sha256') for f in ['features.jsonl','packets.jsonl','enqueue.jsonl']}
for name in ['fixture_paced','fixture_virtual','chunks_paced','chunks_virtual','january_paced','january_virtual']:
 receipts=[json.loads(v) for v in (R/name/'receipts.jsonl').read_text().splitlines()]
 assert all(a['received_monotonic_ns']<=b['received_monotonic_ns'] for a,b in zip(receipts,receipts[1:]))
 assert results[name]['receipt_parity']['status']=='EXACT'
 assert results[name]['counters']['dropped']==results[name]['counters']['overflows']==0
 expected=real if name.startswith('january') else rows
 packets=[json.loads(v)['event_ns'] for v in (R/name/'packets.jsonl').read_text().splitlines()]
 assert packets==[ns for ns,_ in expected]
for key,val in results.items():
 if '__' in key: assert all(val.values())
results['bounded_input']={'packets':len(real),'duration_ns':real[-1][0]-real[0][0],'source':str(source),'cap':20000}
(R/'replay_results.json').write_text(json.dumps(results,indent=2));print(json.dumps(results,indent=2))
