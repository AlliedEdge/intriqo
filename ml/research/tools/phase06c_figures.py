"""Render Phase 6C figures from derived tables without accessing saved predictions."""

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mtick
import numpy as np
import pandas as pd

from intriqo_ml.research.unsw_post_evaluation import ROOT


def finish(figure, folder, name):
    figure.savefig(folder / f"{name}.png", dpi=180, bbox_inches="tight")
    figure.savefig(
        folder / f"{name}.pdf", bbox_inches="tight", metadata={"CreationDate": None}
    )
    plt.close(figure)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT / "phase_06c")
    out = parser.parse_args().out
    folder = out / "figures"
    folder.mkdir()
    audit = out / "audit"
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.titleweight": "bold",
            "font.size": 10,
        }
    )
    fig, ax = plt.subplots(figsize=(9, 6), layout="constrained")
    df = pd.read_csv(audit / "shift.csv")
    order = df[df.start == "selection"].sort_values("ks").field
    for start, end, label, c in [
        ("training_benign", "feb_benign", "Jan train benign → Feb benign", "#007783"),
        ("selection", "feb_benign", "Jan selection → Feb benign", "#c35e27"),
        ("training_attack", "feb_attack", "Jan attacks → Feb attacks", "#56358c"),
    ]:
        subset = df[(df.start == start) & (df.end == end)].set_index("field").loc[order]
        ax.scatter(subset.ks, order.str.replace("_", " "), label=label, color=c, s=28)
    ax.set(
        xlabel="Empirical KS distance",
        title="Native predictor distribution shift",
        xlim=(-0.025, 1.025),
    )
    ax.legend(loc="lower right")
    ax.grid(axis="x", alpha=0.25)
    finish(fig, folder, "feature_shift")

    fig, ax = plt.subplots(figsize=(9, 5), layout="constrained")
    df = pd.read_csv(audit / "transfer.csv")
    order = df[df.budget == 0.001].sort_values("feb_fpr").model.to_list()
    for budget, mark, color in [
        (0.001, "o", "#137277"),
        (0.005, "s", "#bd561b"),
        (0.01, "^", "#6b4695"),
    ]:
        g = df[df.budget == budget].set_index("model").loc[order]
        ax.scatter(
            g.feb_fpr,
            order,
            marker=mark,
            label=f"{budget:.1%} budget",
            color=color,
            s=39,
        )
        ax.axvline(budget, color=color, linestyle="--", alpha=0.45)
    ax.set(
        xscale="log",
        xlabel="Observed February false-positive rate (log scale)",
        title="Every frozen operating point exceeded its development budget",
    )
    ax.xaxis.set_major_formatter(mtick.PercentFormatter(xmax=1))
    ax.grid(axis="x", alpha=0.25)
    ax.legend()
    finish(fig, folder, "operating_point_transfer")

    fig, (ax, ay) = plt.subplots(
        2, 1, sharex=True, figsize=(10, 6), layout="constrained"
    )
    df = pd.read_csv(audit / "frozen_utc_hours.csv")
    df["utc"] = pd.to_datetime(df.utc, utc=True)
    for name, color in [("A", "#007783"), ("rf_cpu", "#c05e28")]:
        g = df[df.model == name]
        ax.plot(g.utc, g.fpr, color=color, marker="o", markersize=3, label=name)
        ay.plot(g.utc, g.recall, color=color, marker="o", markersize=3, label=name)
    ax.axhline(0.001, ls="--", color="#666", label="0.1% development budget")
    ax.set(title="Frozen decisions across February UTC hours", ylabel="Benign FPR")
    ay.set(ylabel="Attack recall", xlabel="First packet UTC")
    for p in [ax, ay]:
        p.yaxis.set_major_formatter(mtick.PercentFormatter(xmax=1))
        p.grid(alpha=0.25)
    ax.legend(ncols=3)
    finish(fig, folder, "february_utc_hours")

    fig, ax = plt.subplots(figsize=(8, 4.5), layout="constrained")
    pairs = pd.read_csv(audit / "endpoint_pairs.csv")
    pairs = pairs[pairs.fp > 0]
    i = np.arange(1, len(pairs) + 1)
    ax.plot(
        i,
        pairs.fp.cumsum() / pairs.fp.sum(),
        color="#9c4a1e",
        lw=2.5,
        label="False positives",
    )
    benign_total = pd.read_csv(audit / "endpoint_pairs.csv").benign.sum()
    ax.plot(
        i,
        pairs.benign.cumsum() / benign_total,
        color="#007783",
        lw=2.5,
        label="All February benign flows",
    )
    ax.set(
        xscale="log",
        xlabel="Endpoint pairs in descending false-positive count",
        ylabel="Cumulative share",
        title="Concentration of false positives and benign exposure",
    )
    ax.yaxis.set_major_formatter(mtick.PercentFormatter(xmax=1))
    ax.legend(loc="lower right")
    ax.grid(alpha=0.25)
    finish(fig, folder, "fp_concentration")

    fig, axes = plt.subplots(1, 2, sharey=True, figsize=(12, 5.5), layout="constrained")
    m = pd.read_csv(out / "ranking/matched.csv")
    for ax, models in zip(
        axes,
        [["A", "rf_cpu", "xgb_cuda", "C", "D"], ["A", "lstm_l16", "lstm_l1", "B", "E"]],
    ):
        for model, color in zip(
            models, ["#007783", "#d26827", "#6055a3", "#4f788d", "#ab4257"]
        ):
            g = m[m.model == model]
            ax.plot(
                range(len(g)), g.recall, marker="o", lw=1.65, label=model, color=color
            )
        ax.set_xticks(
            range(len(g)),
            g.budget.replace("A_observed", "24,167 FP"),
            rotation=25,
            ha="right",
        )
        ax.set_xlabel("Shared empirical FPR cap or FP count")
        ax.grid(alpha=0.25)
        ax.legend()
    axes[0].set_ylabel("Attack recall")
    axes[0].yaxis.set_major_formatter(mtick.PercentFormatter(xmax=1))
    fig.suptitle("Retrospective ranking on consumed February scores", fontweight="bold")
    finish(fig, folder, "matched_recall")


if __name__ == "__main__":
    main()
