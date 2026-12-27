"""Research order-only retired-flow windows. No age or packet-time ordering claims."""
from collections import OrderedDict, deque
import numpy as np
F1_NO_IAT = ('duration_seconds', 'packet_count', 'packets_per_second', 'minor_direction_packet_fraction', 'mean_ipv4_packet_bytes', 'ipv4_direction_byte_imbalance', 'syn_packet_fraction', 'fin_packet_fraction', 'byte_count', 'bytes_per_second', 'min_direction_mean_ipv4_bytes', 'max_direction_mean_ipv4_bytes', 'rst_packet_fraction', 'initial_syn_packet_fraction', 'syn_ack_packet_fraction', 'ack_only_packet_fraction', 'tcp_handshake_started', 'tcp_syn_ack_seen', 'tcp_handshake_completed')

class SequenceBuilder:
    def __init__(self, length=32, max_entities=10000, max_observations=500000):
        if length not in (1,4,8,16,32): raise ValueError('unsupported length')
        self.length=length; self.max_entities=max_entities; self.max_observations=max_observations
        self.history=OrderedDict(); self.seen=set(); self.scope=None; self.last=0; self.evictions=0
    def push(self, *, observation_id, session, epoch, partition, entity, ordinal, features, schema=F1_NO_IAT, shutdown=False):
        if tuple(schema)!=F1_NO_IAT: raise ValueError('feature schema mismatch')
        x=np.asarray(features,dtype=np.float32)
        if x.shape!=(19,) or not np.isfinite(x).all(): raise ValueError('invalid features')
        if observation_id in self.seen: raise ValueError('duplicate observation')
        if len(self.seen)>=self.max_observations: raise ValueError('identity bound exceeded')
        scope=(session,epoch,partition)
        if scope!=self.scope: self.history.clear(); self.last=0; self.scope=scope
        if ordinal<=self.last: raise ValueError('noncausal ordinal')
        self.last=ordinal; self.seen.add(observation_id)
        # Shutdown targets are isolated; terminal iteration order is not behavioural context.
        if shutdown: history=deque(maxlen=self.length)
        else:
            history=self.history.pop(entity,deque(maxlen=self.length))
        history.append((observation_id,x.copy()))
        if not shutdown:
            self.history[entity]=history
            if len(self.history)>self.max_entities: self.history.popitem(last=False); self.evictions+=1
        result=np.zeros((self.length,19),np.float32); mask=np.zeros(self.length,bool)
        n=len(history); result[-n:]=np.stack([v for _,v in history]); mask[-n:]=True
        return result,mask,tuple(k for k,_ in history)

def build_batch(observations, **kwargs):
    builder=SequenceBuilder(**kwargs)
    return [builder.push(**row) for row in observations]
