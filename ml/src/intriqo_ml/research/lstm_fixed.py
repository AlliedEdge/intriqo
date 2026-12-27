"""Fixed Phase 5B CUDA exploratory LSTM; inputs are sealed sequence-index arrays."""
import argparse,hashlib,json,os,random,resource,time
from pathlib import Path
import numpy as np
os.environ.setdefault('CUBLAS_WORKSPACE_CONFIG',':4096:8')
import torch
from torch import nn
from torch.nn.utils.rnn import pack_padded_sequence
from .gpu_monitor import GpuMonitor
from .unsw_benign_threshold import select_benign_thresholds
ROOT=Path(os.environ.get('INTRIQO_PHASE05B_ROOT','/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05b'))
LOG_COLS=(0,1,2,4,8,9,10,11)
def digest(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
class Model(nn.Module):
 def __init__(self):
  super().__init__();self.lstm=nn.LSTM(19,128,2,dropout=.2,batch_first=True);self.head=nn.Sequential(nn.Linear(128,64),nn.ReLU(),nn.Linear(64,1))
 def forward(self,x,lengths):
  packed=pack_padded_sequence(x,lengths.cpu(),batch_first=True,enforce_sorted=False)
  _,(h,_)=self.lstm(packed);return self.head(h[-1]).squeeze(-1)
def arrays(part):
 return tuple(np.load(ROOT/(part+'_'+s+'.npy'),mmap_mode='r') for s in ('context','windows','lengths','labels'))
def preprocess(x,mu,sd):
 x=x.copy();x[...,LOG_COLS]=np.log1p(x[...,LOG_COLS]);return np.ascontiguousarray((x-mu)/sd,dtype=np.float32)
def batch(context,windows,lengths,indices,seq_len,mu,sd,device):
 w=windows[indices,-seq_len:];n=np.minimum(lengths[indices].astype('i8'),seq_len)
 out=np.zeros((len(indices),seq_len,19),np.float32)
 for j,k in enumerate(n):out[j,:k]=context[w[j,-k:]]
 out=preprocess(out,mu,sd);out[np.arange(seq_len)[None,:]>=n[:,None]]=0
 return torch.from_numpy(out).to(device),torch.from_numpy(n).to(device)
def score(model,arr,seq_len,mu,sd,device,batch_size=512):
 context,windows,lengths,_=arr;v=np.empty(len(lengths),np.float32);model.eval();start=time.perf_counter()
 with torch.inference_mode():
  for i in range(0,len(v),batch_size):
   ids=np.arange(i,min(i+batch_size,len(v)));xx,ll=batch(context,windows,lengths,ids,seq_len,mu,sd,device)
   v[i:i+len(ids)]=torch.sigmoid(model(xx,ll)).cpu().numpy().astype('f')
 return v,time.perf_counter()-start
def main():
 a=argparse.ArgumentParser();a.add_argument('--length',type=int,choices=(1,16),required=True);z=a.parse_args();L=z.length;out=ROOT/('lstm_l'+str(L));out.mkdir(exist_ok=False)
 seal=json.loads((ROOT/'sequence_manifest.json').read_text());assert seal['status']=='SEALED_BEFORE_VALID_FITS'
 for name,expected in seal['files'].items():assert digest(ROOT/name)==expected
 protocol=json.loads((ROOT/'protocol.json').read_text());assert protocol['status']=='FROZEN_BEFORE_FITS' and L in protocol['lengths'];assert digest(Path('research/LSTM_TRAINING_PROTOCOL.md'))==protocol['protocol_sha256']
 torch.manual_seed(41);np.random.seed(41);random.seed(41);torch.use_deterministic_algorithms(True);torch.backends.cudnn.benchmark=False
 assert torch.cuda.is_available();device='cuda';train=arrays('training');context,windows,lengths,y=train
 assert len(y)==381009 and int(y.sum())==9691 and (lengths>0).all()
 target=context[windows[:,-1]];temp=target.copy();temp[:,LOG_COLS]=np.log1p(temp[:,LOG_COLS]);mu=temp.mean(axis=0,dtype=np.float64).astype('f');sd=temp.std(axis=0,dtype=np.float64).astype('f');sd=np.maximum(sd,1e-6);np.savez(out/'normalisation.npz',mean=mu,std=sd,log_columns=np.asarray(LOG_COLS))
 model=Model().to(device);opt=torch.optim.AdamW(model.parameters(),lr=.001);criterion=nn.BCEWithLogitsLoss(pos_weight=torch.tensor([protocol['positive_weight']],device=device));monitor=GpuMonitor(out/'gpu_telemetry.jsonl',interval_seconds=.2);monitor.start();curve=[];started=time.perf_counter();peak_batch=0
 try:
  for epoch in range(20):
   model.train();perm=np.random.default_rng(41+epoch).permutation(len(y));total=0.;correct=0;torch.cuda.reset_peak_memory_stats();start=time.perf_counter()
   for offset in range(0,len(y),512):
    ids=perm[offset:offset+512];xx,ll=batch(context,windows,lengths,ids,L,mu,sd,device);yy=torch.from_numpy(np.asarray(y[ids],dtype='f')).to(device)
    opt.zero_grad(set_to_none=True);logits=model(xx,ll);loss=criterion(logits,yy)
    if not torch.isfinite(loss):raise FloatingPointError('nonfinite loss')
    loss.backward()
    if not all(p.grad is None or torch.isfinite(p.grad).all() for p in model.parameters()):raise FloatingPointError('nonfinite gradient')
    nn.utils.clip_grad_norm_(model.parameters(),1.0);opt.step()
    total+=float(loss.detach())*len(ids);correct+=int(((logits.detach()>=0)==(yy>=.5)).sum());peak_batch=max(peak_batch,torch.cuda.max_memory_allocated())
   torch.cuda.synchronize();entry={'epoch':epoch+1,'weighted_training_loss':total/len(y),'training_accuracy_at_logit_zero':correct/len(y),'seconds':time.perf_counter()-start,'peak_cuda_allocated_bytes':torch.cuda.max_memory_allocated()};curve.append(entry)
   (out/'training_curve.json').write_text(json.dumps(curve,indent=2));print(json.dumps(entry),flush=True)
  fit_seconds=time.perf_counter()-started
 finally:telemetry=monitor.stop()
 for name,expected in seal['files'].items():assert digest(ROOT/name)==expected
 torch.save({'state_dict':model.state_dict(),'optimizer_state_dict':opt.state_dict(),'epoch':20,'protocol_sha256':digest(ROOT/'protocol.json'),'length':L,'feature_order':list(__import__('intriqo_ml.research.temporal_sequences',fromlist=['F1_NO_IAT']).F1_NO_IAT)},out/'final.pt')
 fixture=np.arange(128);xx,ll=batch(context,windows,lengths,fixture,L,mu,sd,device);model.eval()
 with torch.inference_mode():before=torch.sigmoid(model(xx,ll)).cpu().numpy().astype('f')
 reloaded=Model().to(device);checkpoint=torch.load(out/'final.pt',map_location=device,weights_only=False);reloaded.load_state_dict(checkpoint['state_dict']);reloaded.eval()
 with torch.inference_mode():after=torch.sigmoid(reloaded(xx,ll)).cpu().numpy().astype('f')
 maxdiff=float(np.max(np.abs(after-before)));assert maxdiff<=1e-6
 np.save(out/'reload_fixture_scores.npy',after)
 selection=arrays('model_selection');scores,sel_seconds=score(reloaded,selection,L,mu,sd,device);points=select_benign_thresholds(scores);np.save(out/'selection_scores.npy',scores)
 (out/'threshold_receipt.json').write_text(json.dumps({'selection_rows':len(scores),'cold_starts':int((selection[2]==1).sum()),'scores_sha256':digest(out/'selection_scores.npy'),'points':points,'quantiles':{str(q):float(np.quantile(scores,q)) for q in (0,.5,.9,.99,.999,1)}},indent=2))
 # Measure device inference independently for one input and a full batch.
 timings={}
 with torch.inference_mode():
  for n in (1,512):
   ids=np.arange(n);bx,bl=batch(context,windows,lengths,ids,L,mu,sd,device)
   for _ in range(5):reloaded(bx,bl)
   torch.cuda.synchronize();t=time.perf_counter()
   for _ in range(50):reloaded(bx,bl)
   torch.cuda.synchronize();timings[str(n)]={'milliseconds_per_call':1000*(time.perf_counter()-t)/50,'rows_per_second':n*50/(time.perf_counter()-t)}
 cpu=Model();cpu.load_state_dict(torch.load(out/'final.pt',map_location='cpu',weights_only=False)['state_dict']);cpu.eval()
 with torch.inference_mode():cpu_scores=torch.sigmoid(cpu(xx.cpu(),ll.cpu())).numpy().astype('f')
 report={'status':'TRAINED_FIXED_FINAL_EPOCH_RESEARCH_ONLY','length':L,'training_rows':len(y),'attacks':int(y.sum()),'epochs':20,'fit_seconds':fit_seconds,'peak_process_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'peak_cuda_allocated_bytes':peak_batch,'gpu_telemetry':telemetry,'torch_version':torch.__version__,'device':torch.cuda.get_device_name(),'model_sha256':digest(out/'final.pt'),'model_bytes':(out/'final.pt').stat().st_size,'normalisation_sha256':digest(out/'normalisation.npz'),'reload_max_abs_score_diff':maxdiff,'cpu_fixture_max_abs_score_diff':float(np.max(np.abs(cpu_scores-before))),'selection_scoring_seconds':sel_seconds,'inference_timings':timings,'threshold_receipt_sha256':digest(out/'threshold_receipt.json'),'training_only_diagnostics':True}
 (out/'training_report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
