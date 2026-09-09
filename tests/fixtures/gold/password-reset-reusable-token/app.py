import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from harness import make_vibe

VibeApp = make_vibe(token_single_use=False)
