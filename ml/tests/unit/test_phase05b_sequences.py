"""Fixed sequence materialization integrity, without loading any diagnostic partition."""

import os
from pathlib import Path
import numpy as np
import pytest
from intriqo_ml.research.temporal_sequences import SequenceBuilder,F1_NO_IAT


@pytest.mark.research_inputs(
    (
        "phase05b",
        *(
            f"{part}_{name}.npy"
            for part in ("training", "model_selection")
            for name in ("context", "windows", "lengths", "labels")
        ),
    )
)
def test_materialized_training_selection_isolation_and_target_position():
    root = Path(os.environ["INTRIQO_PHASE05B_ARTIFACTS"])
    for part, n in [("training", 381009), ("model_selection", 74058)]:
        context = np.load(root / (part + "_context.npy"), mmap_mode="r")
        windows = np.load(root / (part + "_windows.npy"), mmap_mode="r")
        lengths = np.load(root / (part + "_lengths.npy"), mmap_mode="r")
        labels = np.load(root / (part + "_labels.npy"), mmap_mode="r")
        assert len(windows) == len(lengths) == len(labels) == n
        assert context.shape[1] == 19 and windows.shape[1] == 16
        assert np.all(windows[:, -1] >= 0) and np.all((lengths >= 1) & (lengths <= 16))
        for j in [0, 1, 100, n - 1]:
            ids = windows[j]
            assert np.all(ids[: -int(lengths[j])] == -1)
            assert np.all(ids[-int(lengths[j]) :] <= ids[-1])
            assert ids[-1] < len(context)
        if part == "model_selection":
            assert not np.any(labels)
        else:
            assert int(labels.sum()) == 9691


def test_context_is_label_blind_and_future_cannot_change_past():
    def run(labels):
        b=SequenceBuilder(16)
        outputs=[]
        for i,label in enumerate(labels):
            # Label is intentionally not supplied to the builder.
            outputs.append(b.push(observation_id=str(i),session='s',epoch='e',partition='training',entity=('a','b'),ordinal=i+1,features=np.full(19,i,np.float32))[0])
        return outputs
    a=run([0,1,0]);b=run([1,0,1,0,1]);assert all(np.array_equal(x,y) for x,y in zip(a,b))
    assert F1_NO_IAT[0]=='duration_seconds' and len(F1_NO_IAT)==19
