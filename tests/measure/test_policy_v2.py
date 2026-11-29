"""``tundravm.policy/2``: multi-value registers, unverifiable registers, the validator config."""

from __future__ import annotations

import pytest

from tundravm.declarative.utils import Tdxs
from tundravm.errors import MeasurementError, ValidationError
from tundravm.measure.policy import (
    policy_payload,
)

A, B, C, D = ("a" * 96, "b" * 96, "c" * 96, "d" * 96)


def test_a_list_is_refused_as_an_expected_measurement() -> None:
    with pytest.raises(ValidationError, match="one hex string"):
        Tdxs(expected_measurements={"rtmr0": (A, B)}).compose()  # type: ignore[dict-item]


def test_an_azure_policy_builds_an_azure_validator_when_vtpm_pcrs_are_present() -> None:
    gaps = dict.fromkeys(("MRTD", "RTMR0", "RTMR1", "RTMR2"), "paravisor")
    empty_azure = policy_payload(
        scheme="azure",
        tool="tundravm-measure 1.0",
        registers={},
        unverifiable=gaps,
        artifact_path="disk.vhd",
        artifact_sha256="0" * 64,
    )
    with pytest.raises(MeasurementError, match="accepts no register or vTPM PCR"):
        Tdxs.from_policy(empty_azure)

    pcrs = {"PCR4": "11" * 32, "PCR9": "22" * 32, "PCR11": "33" * 32}
    with_pcrs = policy_payload(
        scheme="azure",
        tool="tundravm-measure 1.0",
        registers={},
        unverifiable=gaps,
        artifact_path="disk.vhd",
        artifact_sha256="0" * 64,
        extra={"vtpm_pcrs": pcrs},
    )
    verifier = Tdxs.from_policy(with_pcrs)
    assert verifier.validator == "azure"
    assert verifier.expected_pcrs == pcrs
