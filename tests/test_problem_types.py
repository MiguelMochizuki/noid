from noid.detect import DETECTORS
from noid.problem_types import LABELS, ProblemType, classify


def test_every_detector_and_enum_value_is_filterable():
    assert set(ProblemType) == LABELS.keys()
    for signature_id, (signature, kind) in DETECTORS.items():
        assert classify(str(signature_id), signature) == ProblemType(kind)
    assert classify("unregistered", "new upstream signature") == ProblemType.OTHER
