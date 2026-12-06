"""Test fixtures. Loads mcp_core by file path so we don't trigger
strix.tools.__init__ (which imports playwright and the full sandbox stack)."""

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))  # lets `redteam.lab.*` import


def _load_mcp_core():
    path = REPO_ROOT / "strix" / "tools" / "mcp_client" / "mcp_core.py"
    spec = importlib.util.spec_from_file_location("mcp_core_standalone", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses resolves __module__ via sys.modules
    spec.loader.exec_module(mod)
    return mod


mcp_core = _load_mcp_core()
