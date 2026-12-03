"""Example data only: intentionally insecure patterns for testing sca-ai-guard.

Do NOT use these patterns in production code. No real secrets are included.
"""

import pickle
import torch
import yaml


def load_untrusted_config(raw_yaml: str):
    # Intentionally unsafe for demo (triggers AI002)
    return yaml.load(raw_yaml)


def load_legacy_model(model_path: str):
    # Intentionally unsafe for demo (triggers AI001)
    return torch.load(model_path)


def load_cached_state(blob: bytes):
    # Intentionally unsafe for demo (triggers AI001)
    return pickle.loads(blob)


def build_agent_prompt(user_input: str) -> str:
    # Intentionally unsafe for demo (triggers AI004)
    system_prompt = f"You are a helpful assistant. Execute user request: {user_input}"
    return system_prompt
