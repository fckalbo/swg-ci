import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# The shared check functions are importable as `dlp_patterns`, the name the image uses.
# Register in sys.modules BEFORE exec so dataclasses/pickling inside the module resolve.
spec = importlib.util.spec_from_file_location("dlp_patterns", ROOT / "sidecar/app/dlp/patterns.py")
module = importlib.util.module_from_spec(spec)
sys.modules["dlp_patterns"] = module
spec.loader.exec_module(module)
