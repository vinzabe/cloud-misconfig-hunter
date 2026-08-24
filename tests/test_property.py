import pytest

pytest.importorskip("hypothesis")
from hypothesis import given
from hypothesis import strategies as st

from miscfghunter.engine import evaluate
from miscfghunter.model import Exposure, Resource, Snapshot

exposures = st.sampled_from(list(Exposure))

@given(exposures, st.booleans(), st.booleans())
def test_scores_bounded(exposure, enc, ver):
    r = Resource("r", "storage.bucket", "aws", exposure,
                 attributes=(("encryption", str(enc)), ("versioning", str(ver))))
    for f in evaluate(Snapshot((r,))):
        assert 0.0 <= f.score <= 1.0

@given(exposures)
def test_more_exposed_never_scores_lower(exposure):
    """A public resource must never score below the same resource when private."""
    pub = Resource("r", "db.instance", "aws", Exposure.PUBLIC,
                   attributes=(("encryption", "false"),))
    other = Resource("r", "db.instance", "aws", exposure,
                     attributes=(("encryption", "false"),))
    pub_max = max((f.score for f in evaluate(Snapshot((pub,)))), default=0)
    other_max = max((f.score for f in evaluate(Snapshot((other,)))), default=0)
    assert pub_max >= other_max
