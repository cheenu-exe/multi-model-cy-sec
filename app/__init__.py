import os

__version__ = "3.0.0"
# Use LiteLLM's bundled price list instead of fetching it at import time.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
