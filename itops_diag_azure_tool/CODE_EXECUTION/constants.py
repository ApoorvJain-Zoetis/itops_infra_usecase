 # Module-level constants for the agent.
from pathlib import Path
import os

# Health check constants
HEALTHY_STATUS = {"status": "Healthy"}
UNHEALTHY_STATUS = {"status": "Unhealthy", "error": None}

__all__ = [name for name, val in globals().items() if name.isupper()]