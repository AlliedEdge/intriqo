"""Engineering fixture only; no claimed detection or held-out model metrics."""
import json,time
from pathlib import Path
import numpy as np
import torch
from torch.nn.utils.rnn import pack_padded_sequence
from intriqo_ml.research.temporal_sequences import build_batch
out=Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05a')
import argparse
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=out/'cuda_smoke.json');destination=parser.parse_args().output
if destination.exists(): raise FileExistsError(destination)
destination.parent.mkdir(parents=True,exist_ok=True)
assert torch.cuda.is_available()
torch.manual_seed(41);np.random.seed(41)
results=[]
for length in (1,4,8,16,32):
 rows=[dict(observation_id=str(i),session='fixture',epoch='e',partition='engineering',entity=('pair',i%3),ordinal=i+1,features=np.random.rand(19).astype('f')) for i in range(64)]
 windows=build_batch(rows,length=length)
 # Convert explicit left-padded windows to right-padded valid prefixes for packing.
 x=np.zeros((64,length,19),np.float32); lens=[]
 for i,(v,mask,_) in enumerate(windows):
  n=int(mask.sum());x[i,:n]=v[mask];lens.append(n)
 model=torch.nn.LSTM(19,8,batch_first=True).cuda();head=torch.nn.Linear(8,1).cuda()
 optim=torch.optim.Adam(list(model.parameters())+list(head.parameters()),lr=.001)
 tensor=torch.tensor(x,device='cuda');target=torch.tensor([i%2 for i in range(64)],dtype=torch.float32,device='cuda')
 torch.cuda.reset_peak_memory_stats();torch.cuda.synchronize();t=time.perf_counter()
 packed=pack_padded_sequence(tensor,torch.tensor(lens),batch_first=True,enforce_sorted=False)
 _,(h,_) = model(packed);loss=torch.nn.functional.binary_cross_entropy_with_logits(head(h[-1]).squeeze(-1),target)
 loss.backward();finite=all(p.grad is not None and torch.isfinite(p.grad).all().item() for p in list(model.parameters())+list(head.parameters()));optim.step();torch.cuda.synchronize()
 results.append({'length':length,'batch':64,'features':19,'loss_engineering_only':loss.item(),'finite_gradients':finite,'seconds':time.perf_counter()-t,'peak_cuda_bytes':torch.cuda.max_memory_allocated(),'valid_lengths':sorted(set(lens))})
assert all(r['finite_gradients'] for r in results)
destination.write_text(json.dumps({'scope':'ENGINEERING_FIXTURE_ONLY','torch':torch.__version__,'device':torch.cuda.get_device_name(),'results':results},indent=2));print(json.dumps(results))
