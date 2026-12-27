"""Training-only provenance audit and order-only sequence feasibility; no model evaluation."""
import json,time,resource
from pathlib import Path
from collections import Counter
import numpy as np
import pyarrow.parquet as pq
from intriqo_ml.research.temporal_sequences import SequenceBuilder
R=Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived')
import argparse
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=R/'phase_05a');O=parser.parse_args().output;O.mkdir(parents=True,exist_ok=True)
if (O/'split_protocol.json').exists(): raise FileExistsError(O/'split_protocol.json')
T=R/'phase_04c/prefix31-native-tables-v1'
def save(name,obj): (O/name).write_text(json.dumps(obj,indent=2))
# Freeze algorithm and minima before reading class outcomes for candidate assignments.
save('split_protocol.json',{'version':'phase05a-development-v1','scope':'original_training_only','groups':'transitive connection tuple, endpoint pair, source CSV identity, GT identity and global attack episodes separated by >120 seconds','episode_rule':'merge attack observation intervals separated by <=120 seconds; conservative proxy, not independently annotated campaigns','chronological_cuts':'25%,50%,75% of training event-time extent','embargo_seconds':120,'min_per_side':{'benign':100,'attack':100,'separable_attack_episodes':2},'fallback':'deterministic component-index modulo 5 exploratory holdout; no row randomization','no_model_experiments':True})
m=pq.read_table(R/'phase_04c/prefix31-f1-matrices-v1/training.parquet'); ids=m['observation_id'].to_pylist(); lookup={v:i for i,v in enumerate(ids)}; n=len(ids)
y=m['binary_target'].to_numpy(); families=m['attack_family'].to_pylist(); x=np.column_stack([m[c].to_numpy() for c in m.column_names[1:-2]]).astype('f')
p={r['observation_id']:r for r in pq.read_table(T/'provenance.parquet').to_pylist() if r['observation_id'] in lookup}
a={r['observation_id']:r for r in pq.read_table(T/'alignment_evidence.parquet').to_pylist() if r['observation_id'] in lookup}
start=np.array([np.datetime64(p[k]['first_seen'].rstrip('Z'),'ns').astype('int64') for k in ids]); end=np.array([np.datetime64(p[k]['last_seen'].rstrip('Z'),'ns').astype('int64') for k in ids]); parent=np.arange(n)
def find(i):
 while parent[i]!=i: parent[i]=parent[parent[i]]; i=int(parent[i])
 return i
def union(i,j): parent[find(j)]=find(i)
seen={}
for i,k in enumerate(ids):
 r=p[k]; keys=[('tuple',r['tuple_group']),('entity',tuple(sorted((r['src_ip'],r['dst_ip']))))]+[('source',v) for v in a[k]['source_rows']]+[('gt',v) for v in a[k]['gt_rows']]
 for key in keys:
  if key in seen: union(i,seen[key])
  else: seen[key]=i
attacks=sorted(np.flatnonzero(y==1),key=lambda i:start[i]); episodes=[]
for i in attacks:
 if not episodes or start[i]>episodes[-1]['end']+120_000_000_000: episodes.append({'start':int(start[i]),'end':int(end[i]),'rows':[int(i)]})
 else: episodes[-1]['end']=max(episodes[-1]['end'],int(end[i])); episodes[-1]['rows'].append(int(i))
for e in episodes:
 for i in e['rows']: union(e['rows'][0],i)
groups=np.array([find(i) for i in range(n)]); unique=sorted(set(groups)); mins={g:int(start[groups==g].min()) for g in unique}; maxs={g:int(end[groups==g].max()) for g in unique}
def support(mask):
 selected=np.flatnonzero(mask); es=sum(any(mask[i] for i in e['rows']) for e in episodes)
 return {'rows':len(selected),'benign':int((y[mask]==0).sum()),'attack':int((y[mask]==1).sum()),'attack_episodes':es}
folds=[]; assignments={}
for fraction in (.25,.5,.75):
 cut=int(start.min()+fraction*(end.max()-start.min())); tr=np.array([maxs[g]<cut-120_000_000_000 for g in groups]); va=np.array([mins[g]>cut+120_000_000_000 for g in groups]); st,sv=support(tr),support(va)
 valid=all(s['benign']>=100 and s['attack']>=100 and s['attack_episodes']>=2 for s in (st,sv))
 folds.append({'fraction':fraction,'cut_ns':cut,'train':st,'validation':sv,'excluded':int((~(tr|va)).sum()),'ready':valid})
 assignments[str(fraction)]=np.where(tr,'train',np.where(va,'validation','excluded')).tolist()
held={g for j,g in enumerate(sorted(unique,key=lambda g:min(ids[i] for i in np.flatnonzero(groups==g)))) if j%5==0}; va=np.isin(groups,list(held)); fallback={'train':support(~va),'validation':support(va)}
fallback['ready']=all(s['benign']>=100 and s['attack']>=100 and s['attack_episodes']>=2 for s in fallback.values())
save('split_feasibility.json',{'rows':n,'attack_episodes_proxy':len(episodes),'independent_attack_components':len(set(groups[y==1])),'components':len(unique),'chronological_folds':folds,'group_held_out_exploratory':fallback,'episodes':[{'start_ns':e['start'],'end_ns':e['end'],'attacks':len(e['rows'])} for e in episodes]})
import pyarrow as pa
pq.write_table(pa.table({'observation_id':ids,'component':groups,**assignments,'exploratory':np.where(va,'validation','train')}),O/'development_assignments.parquet')
b=SequenceBuilder(); hist=Counter(); family=Counter(); entities=Counter(); shutdown=0; t=time.perf_counter()
for i in sorted(range(n),key=lambda i:p[ids[i]]['ingest_ordinal']):
 r=p[ids[i]]; entity=tuple(sorted((r['src_ip'],r['dst_ip']))); entities[entity]+=1; terminal=r['export_reason']=='shutdown_flush'; shutdown+=terminal
 _,mask,_=b.push(observation_id=ids[i],session=r['parent'],epoch=r['engine_instance_id'],partition='training_order_only_audit',entity=entity,ordinal=r['ingest_ordinal'],features=x[i],shutdown=terminal)
 hist[int(mask.sum())]+=1; family[(str(families[i]),int(mask.sum()))]+=1
elapsed=time.perf_counter()-t
save('sequence_feasibility.json',{'scope':'original training order-only, no held-out model evidence','rows':n,'entities':len(entities),'repeated_entities':sum(v>1 for v in entities.values()),'prefix_histogram':dict(hist),'cold_start_rate':hist[1]/n,'shutdown_isolated':shutdown,'family_prefix_counts':{str(k):v for k,v in family.items()},'context_age':'UNQUALIFIED_NOT_COMPUTED','seconds':elapsed,'rows_per_second':n/elapsed,'peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'evictions':b.evictions})
print((O/'split_feasibility.json').read_text()); print('sequence seconds',elapsed)
