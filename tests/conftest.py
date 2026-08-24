from pathlib import Path

import pytest

from miscfghunter.loader import load_snapshot

FIX = Path(__file__).parent / "fixtures"

@pytest.fixture
def snapshot():
    return load_snapshot(FIX / "snapshot.json")
