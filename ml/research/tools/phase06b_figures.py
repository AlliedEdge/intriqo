"""Publication figures from held-out receipts. Does not perform inference."""

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import Normalize
import numpy as np
import pyarrow.parquet as pq

from intriqo_ml.research.unsw_heldout_score import BASE, MODELS, ROOT

NAMES = dict(
    zip(
        MODELS,
        (
            "Logistic regression",
            "RF",
            "XGBoost",
            "cuML RF",
            "LSTM-L1",
            "LSTM-L16",
            "A · raw mean",
            "B · percentile mean",
            "C · two trees",
            "D · L1 mean",
            "E · percentile max",
        ),
    )
)
C = dict(
    zip(
        MODELS,
        [plt.get_cmap("tab20")(i) for i in (10, 0, 2, 4, 6, 8, 12, 14, 16, 18, 5)],
    )
)
SCOPE = "Frozen February within-laboratory evaluation · UNSW-NB15 chunks 1–26 · 965,892 observations."
LIMIT = "One held-out lab acquisition prefix. Formal independent-network admission remains blocked."


def pdata(summary, budget=0.001):
    return {r["model"]: r for r in summary["operating_points"] if r["budget"] == budget}


def save(out, fig, name, detail, captions):
    fig.text(
        0.035,
        0.026,
        SCOPE + " Single acquisition.\n" + detail,
        fontsize=8,
        color="#34465b",
        va="bottom",
    )
    fig.savefig(
        out / (name + ".png"),
        dpi=260,
        facecolor="white",
        bbox_inches="tight",
        pad_inches=0.15,
    )
    fig.savefig(
        out / (name + ".pdf"), facecolor="white", bbox_inches="tight", pad_inches=0.15
    )
    plt.close(fig)
    captions.append({"file": name, "caption": " ".join([SCOPE, detail, LIMIT])})


def ranklines(out, analysis, summary, captions):
    ranks = {r["model"]: r for r in summary["rankings"]}
    for name in ("roc", "pr"):
        roc = name == "roc"
        fig, ax = plt.subplots(figsize=(9, 6))
        fig.subplots_adjust(bottom=0.17, right=0.72)
        for k in MODELS:
            t = pq.read_table(analysis / "curves" / f"{k}.parquet")
            row = ranks[k]
            xp = t["fpr" if roc else "recall"].to_numpy() * 100
            yp = t["recall" if roc else "precision"].to_numpy() * 100
            # Downsample only display geometry. Exact grouped curves are in Parquet.
            at = np.unique(np.linspace(0, len(xp) - 1, min(len(xp), 18000), dtype=int))
            value = row["roc_auc" if roc else "average_precision"]
            ax.plot(
                xp[at],
                yp[at],
                label=f"{NAMES[k]}  {value:.3f}",
                color=C[k],
                lw=2.0 if k in ("A", "rf_cpu") else 1.2,
                ls="-" if k in BASE or k == "A" else "--",
            )
        if roc:
            ax.plot(
                [0, 100],
                [0, 100],
                color="#9099a7",
                lw=1,
                ls=":",
                label="Random ranking",
            )
        else:
            ax.axhline(
                100 * summary["attack"] / summary["rows"],
                color="#9099a7",
                ls=":",
                label="Attack prevalence",
            )
        ax.set(
            xlim=(0, 100),
            ylim=(0, 102),
            xlabel="False-positive rate (%)" if roc else "Attack recall (%)",
            ylabel="Attack recall (%)" if roc else "Attack precision (%)",
            title="ROC ranking curves" if roc else "Precision–recall ranking curves",
        )
        ax.legend(loc="upper left", bbox_to_anchor=(1.03, 1), frameon=False, fontsize=8)
        detail = (
            "ROC-AUC in legend." if roc else "Tie-aware average precision in legend."
        ) + " Curves describe ranking across score cutoffs."
        save(out, fig, name, detail, captions)


def operating(out, summary, captions):
    fig, axs = plt.subplots(1, 3, figsize=(14, 5.4), sharey=True)
    fig.subplots_adjust(left=0.059, right=0.83, bottom=0.2, wspace=0.17)
    handles = []
    for ax, budget in zip(axs, (0.001, 0.005, 0.01)):
        rows = pdata(summary, budget)
        x = [100 * rows[k]["fpr"] for k in MODELS]
        lower = min(0.02, min([q for q in x if q > 0], default=0.02) / 2)
        ax.set_xscale("symlog", linthresh=lower)
        ax.axvline(budget * 100, color="#778594", ls="--", lw=1.3)
        for k in MODELS:
            r = rows[k]
            h = ax.scatter(
                100 * r["fpr"],
                100 * r["recall"],
                color=C[k],
                s=48,
                marker="D" if k in ("A", "rf_cpu") else "o",
                label=NAMES[k],
            )
            if ax is axs[0]:
                handles.append(h)
        ax.set(xlabel="Observed FPR (%)", title=f"{100*budget:g}% development budget")
    axs[0].set_ylabel("Attack recall (%)")
    fig.legend(
        handles=handles,
        loc="center left",
        bbox_to_anchor=(0.845, 0.52),
        frameon=False,
        fontsize=8,
    )
    fig.suptitle("Frozen thresholds under February traffic")
    save(
        out,
        fig,
        "frozen_operating_points",
        "Dashed lines mark preset FPR caps on a symmetric log scale. Each point uses its original threshold.",
        captions,
    )


def families(out, summary, captions):
    support = summary["family_support"]
    names = sorted(support)
    rows = {
        (r["model"], r["family"]): r
        for r in summary["family_recall"]
        if r["budget"] == 0.001
    }
    value = np.array([[100 * rows[k, f]["recall"] for f in names] for k in MODELS])
    fig, ax = plt.subplots(figsize=(12, 7))
    fig.subplots_adjust(left=0.17, right=0.96, bottom=0.26)
    im = ax.imshow(value, cmap="YlGnBu", vmin=0, vmax=100, aspect="auto")
    for i, j in np.ndindex(value.shape):
        ax.text(
            j,
            i,
            f"{value[i,j]:.1f}",
            ha="center",
            va="center",
            fontsize=8,
            color="white" if value[i, j] > 70 else "#14263c",
        )
    ax.set_xticks(
        range(len(names)),
        [f"{k}\n(n={support[k]:,})" for k in names],
        rotation=34,
        ha="right",
        fontsize=8,
    )
    ax.set_yticks(range(len(MODELS)), [NAMES[k] for k in MODELS], fontsize=9)
    ax.set_title("Binary detection recall by source attack family")
    fig.colorbar(im, ax=ax, label="Recall (%)", shrink=0.85)
    save(
        out,
        fig,
        "attack_family_recall",
        "0.1% development operating points. Each cell measures binary attack detection within a family.",
        captions,
    )


def confusion(out, summary, captions):
    fig, axes = plt.subplots(1, 2, figsize=(9.4, 4.9))
    fig.subplots_adjust(bottom=0.22, wspace=0.52)
    rows = pdata(summary)
    for ax, k in zip(axes, ("A", "rf_cpu")):
        r = rows[k]
        counts = np.array([[r["tn"], r["fp"]], [r["fn"], r["tp"]]])
        fraction = counts / counts.sum(1, keepdims=True)
        ax.imshow(fraction, cmap="Blues", norm=Normalize(0, 1))
        for i, j in np.ndindex((2, 2)):
            ax.text(
                j,
                i,
                f"{counts[i,j]:,}\n{fraction[i,j]:.1%}",
                ha="center",
                va="center",
                color="white" if fraction[i, j] > 0.6 else "#173554",
                fontweight="medium",
            )
        ax.set_xticks([0, 1], ["Benign", "Attack"])
        ax.set_yticks([0, 1], ["Benign", "Attack"])
        ax.set(xlabel="Predicted", ylabel="Source label", title=NAMES[k])
    fig.suptitle("Confusion matrices at the primary development budget")
    save(
        out,
        fig,
        "confusion_primary_reference",
        "Counts and within-class percentages at the frozen 0.1% development budget.",
        captions,
    )


def comparison(out, summary, captions, temporal):
    kinds = (
        ("lstm_l1", "lstm_l16")
        if temporal
        else ("rf_cpu", "xgb_cuda", "lstm_l16", "A", "B", "C", "D", "E")
    )
    fig, axs = plt.subplots(1, 2, figsize=(11, 5.2), sharey=True)
    fig.subplots_adjust(left=0.21, right=0.96, bottom=0.18, wspace=0.09)
    rows = pdata(summary)
    for ax, field, label in zip(
        axs, ("recall", "fpr"), ("Attack recall (%)", "Benign false-positive rate (%)")
    ):
        y = np.arange(len(kinds))
        vals = [100 * rows[k][field] for k in kinds]
        ax.barh(y, vals, color=[C[k] for k in kinds], alpha=0.86, height=0.58)
        ax.set_xlim(0, max(vals) * 1.26 if max(vals) > 0 else 1)
        for i, v in enumerate(vals):
            ax.text(v + max(vals) * 0.022, i, f"{v:.2f}", va="center", fontsize=9)
        ax.set_yticks(y, [NAMES[k] for k in kinds])
        ax.set_xlabel(label)
    axs[0].invert_yaxis()
    fig.suptitle(
        "LSTM target-only and 16-observation history"
        if temporal
        else "Individual constituents and frozen ensemble candidates"
    )
    msg = (
        "L1 and L16 share target IDs and use different frozen scores and thresholds."
        if temporal
        else "B and E used 18,634 later benign selection rows. The other shown models used 74,058."
    )
    save(
        out,
        fig,
        "temporal_comparison" if temporal else "individual_ensemble",
        "0.1% development operating points. " + msg,
        captions,
    )


def runtime(out, summary, root, captions):
    rate = summary["prediction_runtime"]
    inferred = rate["inference_and_preparation_seconds"]
    fig, axs = plt.subplots(1, 2, figsize=(11.5, 5.1))
    fig.subplots_adjust(left=0.18, right=0.96, bottom=0.21, wspace=0.42)
    y = np.arange(len(BASE))
    speed = [rate["rows"] / inferred[k] for k in BASE]
    axs[0].barh(y, speed, color=[C[k] for k in BASE], height=0.58)
    axs[0].set_yticks(y, [NAMES[k] for k in BASE])
    axs[0].invert_yaxis()
    axs[0].set_xscale("log")
    axs[0].set_xlabel("Observations / summed model second")
    axs[0].set_title("Offline batch inference")
    mem = {}
    if (root / "cpu_memory_samples.jsonl").exists():
        with (root / "cpu_memory_samples.jsonl").open() as f:
            for line in f:
                row = json.loads(line)
                for k in ("parent", "lstm", "cuml"):
                    mem[k] = max(mem.get(k, 0), row.get(k, {}).get("VmHWM", 0))
    parts = ("parent", "lstm", "cuml")
    vram = [
        max(
            [
                r["telemetry"][k]["sampled_peak_process_gpu_memory_mib"] or 0
                for r in summary["resources"]
            ],
            default=0,
        )
        for k in parts
    ]
    positions = np.arange(len(parts))
    axs[1].bar(
        positions - 0.18,
        [mem.get(k, 0) / 1024 for k in parts],
        0.36,
        label="Host peak RSS",
    )
    axs[1].bar(positions + 0.18, vram, 0.36, label="Sampled process VRAM")
    axs[1].legend(frameon=False, fontsize=8)
    axs[1].set(
        xticks=positions,
        xticklabels=["Parent", "LSTM", "cuML"],
        ylabel="MiB",
        title="Process memory",
    )
    fig.suptitle("Held-out offline scoring resources")
    save(
        out,
        fig,
        "inference_resources",
        "RTX 4050 and CPU adapters, batches of 512. Process peaks are separate measurements. Offline timings exclude live packet collection.",
        captions,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root / "phase_06b"
    analysis = root / "checked_metrics"
    summary = json.loads((analysis / "summary.json").read_text())
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "axes.axisbelow": True,
            "grid.alpha": 0.2,
            "pdf.fonttype": 42,
        }
    )
    out = args.output or root / "verified_figures"
    partial = out.with_suffix(".partial")
    if out.exists() or partial.exists():
        raise FileExistsError(out)
    partial.mkdir()
    captions = []
    ranklines(partial, analysis, summary, captions)
    operating(partial, summary, captions)
    families(partial, summary, captions)
    confusion(partial, summary, captions)
    comparison(partial, summary, captions, False)
    comparison(partial, summary, captions, True)
    runtime(partial, summary, root, captions)
    (partial / "captions.json").write_text(json.dumps(captions, indent=2) + "\n")
    partial.rename(out)


if __name__ == "__main__":
    main()
