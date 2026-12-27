import numpy as np
import pytest
from intriqo_ml.research.temporal_sequences import SequenceBuilder,build_batch

def row(i,**kw):
    return dict(observation_id=str(i),session='s',epoch='e',partition='train',entity=('a','b'),ordinal=i,features=np.full(19,i,np.float32),**kw)
@pytest.mark.parametrize('length',[1,4,8,16,32])
def test_prefix_target_padding_and_future_invariance(length):
    b=SequenceBuilder(length); rows=[row(i) for i in range(1,40)]
    first=[b.push(**r) for r in rows[:8]]; saved=[x.copy() for x,_,_ in first]
    rest=[b.push(**r) for r in rows[8:]]; batch=build_batch(rows,length=length)
    for i,((x,mask,ids),(xx,mm,ii)) in enumerate(zip(first+rest,batch)):
        assert np.array_equal(x,xx) and np.array_equal(mask,mm) and ids==ii
        assert ids[-1]==str(i+1) and mask[-1]
        assert mask.sum()==min(i+1,length)
        assert np.all(x[-1]==i+1) and np.all(x[~mask]==0)
    assert all(np.array_equal(saved[i],first[i][0]) for i in range(8))

def test_partition_epoch_reset_and_shutdown_isolation():
    b=SequenceBuilder(4);b.push(**row(1))
    r=row(2);r['partition']='validation';assert b.push(**r)[1].sum()==1
    r=row(3);r['partition']='validation';r['epoch']='new';assert b.push(**r)[1].sum()==1
    r=row(4,shutdown=True);r['partition']='validation';r['epoch']='new';assert b.push(**r)[1].sum()==1

def test_duplicates_late_ordinals_and_bounds():
    b=SequenceBuilder(4,max_entities=1,max_observations=3); b.push(**row(1))
    with pytest.raises(ValueError,match='duplicate'): b.push(**row(1))
    r=row(2);r['ordinal']=1
    with pytest.raises(ValueError,match='ordinal'):b.push(**r)
    r=row(2);r['entity']=('c','d');b.push(**r)
    assert b.evictions==1 and b.push(**row(3))[1].sum()==1
    with pytest.raises(ValueError,match='bound'):b.push(**row(4))

def test_features_only_and_schema():
    b=SequenceBuilder()
    r=row(1);r['features'][0]=np.nan
    with pytest.raises(ValueError): b.push(**r)
    r=row(1);r['schema']=('wrong',)*19
    with pytest.raises(ValueError,match='schema'): b.push(**r)

def test_schema_matches_native_contract():
    from intriqo_ml.research.temporal_sequences import F1_NO_IAT
    from intriqo_ml.research.native_v1_audit import F1_NO_IAT as native
    assert F1_NO_IAT==native
