"""Verify immutable Phase 5B source, checkpoints and benign threshold receipts."""
import hashlib,json,os
from pathlib import Path
import numpy as np
ROOT=Path('/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived');O=Path(os.environ.get('INTRIQO_PHASE05B_ROOT',str(ROOT/'phase_05b')))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
p=json.loads((O/'protocol.json').read_text());assert p['status']=='FROZEN_BEFORE_FITS' and sha(Path('research/LSTM_TRAINING_PROTOCOL.md'))==p['protocol_sha256']
for name,expected in p['input_sha256'].items():assert sha(ROOT/name)==expected
seal=json.loads((O/'sequence_manifest.json').read_text());assert seal['status']=='SEALED_BEFORE_VALID_FITS'
for name,expected in seal['files'].items():assert sha(O/name)==expected
models={}
for length in (1,16):
 d=O/f'lstm_l{length}';r=json.loads((d/'training_report.json').read_text());t=json.loads((d/'threshold_receipt.json').read_text());curve=json.loads((d/'training_curve.json').read_text());scores=np.load(d/'selection_scores.npy')
 assert r['status']=='TRAINED_FIXED_FINAL_EPOCH_RESEARCH_ONLY' and r['length']==length and r['epochs']==len(curve)==20
 assert r['model_sha256']==sha(d/'final.pt') and r['normalisation_sha256']==sha(d/'normalisation.npz')
 assert r['threshold_receipt_sha256']==sha(d/'threshold_receipt.json') and t['scores_sha256']==sha(d/'selection_scores.npy')
 assert scores.dtype==np.float32 and len(scores)==t['selection_rows']==74058
 assert r['reload_max_abs_score_diff']<=1e-6
 assert set(t['points'])=={'0.001','0.005','0.01'}
 for key,point in t['points'].items():
  assert int(np.count_nonzero(scores>=np.float32(point['threshold'])))==point['false_positives']<=point['maximum_false_positives']
 models[f'lstm_l{length}']={'model_sha256':r['model_sha256'],'report_sha256':sha(d/'training_report.json'),'threshold_receipt_sha256':r['threshold_receipt_sha256'],'curve_sha256':sha(d/'training_curve.json'),'score_sha256':t['scores_sha256'],'final_epoch':20}
freeze={'status':'PHASE05B_TWO_FIXED_FINAL_EPOCH_MODELS_FROZEN','protocol_sha256':sha(O/'protocol.json'),'sequence_manifest_sha256':sha(O/'sequence_manifest.json'),'models':models,'historical_attack_fold_gate':'BLOCKED','formal_corpus_admission':'BLOCKED','model_role':'RESEARCH_ONLY'}
(O/'frozen_artifacts.json').write_text(json.dumps(freeze,indent=2));print(json.dumps(freeze))
