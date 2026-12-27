"""Materialize bounded sequence indices from existing native records; no diagnostic access."""
import hashlib,json,time,os
from pathlib import Path
from collections import deque,Counter
import numpy as np
import pyarrow.parquet as pq
from intriqo_ml.research.temporal_sequences import SequenceBuilder,F1_NO_IAT
R=Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived');O=Path(os.environ.get('INTRIQO_PHASE05B_ROOT',str(R/'phase_05b')));O.mkdir(parents=True,exist_ok=True)
if (O/'sequence_manifest.json').exists():raise FileExistsError(O/'sequence_manifest.json')
N=R/'phase_04c/prefix31-isolated-v1';M=R/'phase_04c/prefix31-f1-matrices-v1'
proto=json.loads((O/'protocol.json').read_text());assert proto['status']=='FROZEN_BEFORE_FITS'
for f,d in proto['input_sha256'].items():assert hashlib.sha256((R/f).read_bytes()).hexdigest()==d
report=json.loads((N/'partition_report.json').read_text());cut1=int(round(report['cut1_epoch']*1e9));cut2=int(round(report['cut2_epoch']*1e9));emb=120*10**9
f=pq.read_table(N/'features_f1_no_iat.parquet');assert tuple(f.column_names[1:])==F1_NO_IAT
p=pq.read_table(N/'provenance.parquet');l=pq.read_table(N/'labels.parquet');e=pq.read_table(N/'exclusions.parquet');assert f.num_rows==p.num_rows==l.num_rows
ids=f['observation_id'].to_pylist();assert ids==p['observation_id'].to_pylist()==l['observation_id'].to_pylist();excluded=set(e['observation_id'].to_pylist());del e
x=np.column_stack([f[c].to_numpy() for c in F1_NO_IAT]).astype('f');del f
ordinals=p['ingest_ordinal'].to_numpy();src=p['src_ip'].to_pylist();dst=p['dst_ip'].to_pylist();parents=p['parent'].to_pylist();epochs=p['engine_instance_id'].to_pylist();reasons=p['export_reason'].to_pylist();first=p['first_seen'].to_pylist();last=p['last_seen'].to_pylist();del p
align=l['alignment_status'].to_pylist();eligible=l['eligible'].to_numpy();partition=l['partition'].to_pylist();del l
for name in ('training','model_selection'):
 table=pq.read_table(M/(name+'.parquet'),columns=['observation_id','binary_target']); targets=table['observation_id'].to_pylist();y=table['binary_target'].to_numpy().astype('i1');target_lookup={k:i for i,k in enumerate(targets)}
 if name=='training':assert len(targets)==381009 and int(y.sum())==9691
 else:assert len(targets)==74058 and int(y.sum())==0
 length=16;windows=np.full((len(targets),length),-1,np.int32);count=np.zeros(len(targets),np.uint8);ctx=[];builder=SequenceBuilder(length=16);id_to_ctx={};prior=0;eligible_context=0;unlabelled_context=0;target_seen=0
 for i in np.argsort(ordinals):
  k=ids[i]; end_ns=np.datetime64(last[i].rstrip('Z'),'ns').astype('int64');start_ns=np.datetime64(first[i].rstrip('Z'),'ns').astype('int64')
  in_time=(end_ns<cut1-emb if name=='training' else start_ns>cut1+emb and end_ns<cut2-emb)
  if not in_time or k in excluded or align[i]!='EXACT' or reasons[i]=='shutdown_flush' or not np.isfinite(x[i]).all():continue
  if int(ordinals[i])<=prior:raise ValueError('nonmonotone export ordinal')
  prior=int(ordinals[i]);entity=(parents[i],epochs[i],*sorted((src[i],dst[i])))
  ctx_index=len(ctx);ctx.append(x[i]);id_to_ctx[k]=ctx_index
  _,_,history_ids=builder.push(observation_id=k,session=parents[i],epoch=epochs[i],partition=name,entity=entity,ordinal=int(ordinals[i]),features=x[i],shutdown=False)
  eligible_context+=1
  if k not in target_lookup:unlabelled_context+=1
  else:
   j=target_lookup[k];target_seen+=1;indices=[id_to_ctx[v] for v in history_ids];windows[j,-len(indices):]=indices;count[j]=len(indices)
 if target_seen!=len(targets):raise ValueError(f'{name}: only {target_seen} targets retained; context gate too strict')
 arr=np.stack(ctx).astype('f');assert np.all(count>0)
 np.save(O/(name+'_context.npy'),arr);np.save(O/(name+'_windows.npy'),windows);np.save(O/(name+'_lengths.npy'),count);np.save(O/(name+'_labels.npy'),y)
 receipt={'partition':name,'targets':len(targets),'context_records':len(ctx),'unlabelled_or_non_target_context':unlabelled_context,'cold_starts':int((count==1).sum()),'prefix_histogram':dict(Counter(map(int,count))),'source_order':'native ingest_ordinal','excluded_records':len(ids)-eligible_context,'label_blind_context':True,'max_context_index':int(windows.max())}
 (O/(name+'_sequence_receipt.json')).write_text(json.dumps(receipt,indent=2));print(receipt,flush=True)

files={q.name:hashlib.sha256(q.read_bytes()).hexdigest() for q in O.glob("*.npy")}
(O/"sequence_manifest.json").write_text(json.dumps({"status":"SEALED_BEFORE_VALID_FITS","files":files},indent=2))
