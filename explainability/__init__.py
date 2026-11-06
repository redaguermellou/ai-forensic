"""Explainable AI (XAI) and forensic back-pointer attribution package."""
from .xai_engine import (
    ForensicXAI,
    explain_event_decision,
    format_attribution_table,
)

__all__ = [
    "ForensicXAI",
    "explain_event_decision",
    "format_attribution_table",
]

