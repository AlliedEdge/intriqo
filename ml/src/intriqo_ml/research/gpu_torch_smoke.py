"""Bounded synthetic CUDA/LSTM engineering smoke, not IDS training."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import time

from .dataset_qualification import write_json
from .gpu_monitor import GpuMonitor


def run(output: Path) -> None:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    import torch

    available = torch.cuda.is_available()
    if not available:
        raise RuntimeError("official CUDA torch wheel cannot access GPU")
    device = torch.device("cuda:0")
    props = torch.cuda.get_device_properties(device)
    torch.manual_seed(71)
    torch.cuda.manual_seed_all(71)
    monitor = GpuMonitor(output / "gpu_samples.jsonl", interval_seconds=.2)
    monitor.start()
    torch.cuda.reset_peak_memory_stats(device)
    started = time.perf_counter()
    try:
        a = torch.randn(512, 512, device=device)
        b = torch.randn(512, 512, device=device)
        product = a @ b
        scalar = float(product.square().mean().item())
        lstm = torch.nn.LSTM(input_size=8, hidden_size=16,
            num_layers=1, batch_first=True).to(device)
        head = torch.nn.Linear(16, 1).to(device)
        optimizer = torch.optim.AdamW([*lstm.parameters(), *head.parameters()], lr=.01)
        before = head.weight.detach().clone()
        losses = []
        nonzero_gradient_steps = 0
        for _ in range(50):
            # An arbitrary arithmetic target solely exercises backpropagation.
            sequence = torch.randn(64, 16, 8, device=device)
            target = (sequence[:, :, 0].sum(dim=1) > 0).float()
            optimizer.zero_grad(set_to_none=True)
            state, _ = lstm(sequence)
            logits = head(state[:, -1]).squeeze(1)
            loss = torch.nn.functional.binary_cross_entropy_with_logits(logits, target)
            loss.backward()
            nonzero_gradient_steps += int(head.weight.grad.abs().max().item() > 0)
            optimizer.step()
            losses.append(float(loss.item()))
        torch.cuda.synchronize(device)
        wall = time.perf_counter() - started
        changed = bool(torch.any(before != head.weight).item())
        peak_allocated = torch.cuda.max_memory_allocated(device)
        peak_reserved = torch.cuda.max_memory_reserved(device)
    finally:
        telemetry = monitor.stop()
    if not changed or nonzero_gradient_steps != 50:
        raise ValueError("synthetic CUDA LSTM gradient update failed")
    manifest = {"status": "SYNTHETIC_ENGINEERING_SMOKE_ONLY",
        "scientific_intrusion_detection_result": False,
        "python": platform.python_version(), "torch": torch.__version__,
        "torch_cuda_runtime": torch.version.cuda,
        "cudnn_version": torch.backends.cudnn.version(),
        "cuda_available": available, "device_name": props.name,
        "device_index": 0, "compute_capability": f"{props.major}.{props.minor}",
        "device_total_memory_mib": props.total_memory / 1048576,
        "process_id": os.getpid(), "compute_backend": "CUDA",
        "matrix_product_mean_square": scalar,
        "synthetic_lstm_steps": len(losses),
        "first_loss": losses[0], "last_loss": losses[-1],
        "nonzero_gradient_steps": nonzero_gradient_steps,
        "weight_changed_after_updates": changed,
        "training_wall_seconds": wall,
        "torch_peak_allocated_mib": peak_allocated / 1048576,
        "torch_peak_reserved_mib": peak_reserved / 1048576,
        "telemetry": telemetry}
    write_json(output / "cuda_smoke_result.json", manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    run(parser.parse_args().output)


if __name__ == "__main__":
    main()
