"""Deterministic authorization only; no action execution is implemented.

The authenticated policy service resolves persisted response proposals and records
versioned, auditable decisions. Human review never overrides DENY. Historical
records require fresh validation, and all records carry execution_permitted=False.
"""
