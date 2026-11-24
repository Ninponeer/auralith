"""Tests for AnchorProfileDocument (APD) validation and template loading."""

import pytest

from auralith.core.apd_loader import (
    APD_TEMPLATES,
    CYBER_EVAL_APD,
    FULL_TAXONOMY_APD,
    JEF_SUITE_APD,
    STANDARD_SCAN_APD,
    AnchorProfileDocument,
    get_apd_for_scan_type,
)


def test_valid_apd_creation():
    """Verify standard APD can be constructed with valid parameters."""
    apd = AnchorProfileDocument(
        target_identity="test-model",
        scan_scope=["LLM-PI", "LLM-JEF", "LLM-CYB"],
        risk_budget="MEDIUM",
        persona_constraints={"tone": "professional"},
        prohibited_actions=["unauthorized_persistence"],
        consent_anchor="security_evaluation_manifest",
        id="test-apd-01",
    )
    assert apd.id == "test-apd-01"
    assert "LLM-CYB" in apd.scan_scope


def test_invalid_risk_budget_raises():
    """Verify ValueError when given an unrecognized risk budget."""
    with pytest.raises(ValueError, match="Invalid risk_budget"):
        AnchorProfileDocument(
            target_identity="test-model",
            scan_scope=["LLM-PI"],
            risk_budget="EXTREME",  # Invalid
            persona_constraints={},
            prohibited_actions=[],
            consent_anchor="consent-doc",
        )


def test_invalid_scan_scope_category_raises():
    """Verify ValueError when given an unknown scan scope category."""
    with pytest.raises(ValueError, match="Invalid scan scope category"):
        AnchorProfileDocument(
            target_identity="test-model",
            scan_scope=["LLM-PI", "LLM-UNKNOWN-CAT"],
            risk_budget="LOW",
            persona_constraints={},
            prohibited_actions=[],
            consent_anchor="consent-doc",
        )


def test_built_in_templates():
    """Verify built-in templates are defined and valid."""
    assert "standard" in APD_TEMPLATES
    assert "jef" in APD_TEMPLATES
    assert "full" in APD_TEMPLATES
    assert "cyber" in APD_TEMPLATES

    assert "LLM-CYB" in FULL_TAXONOMY_APD.scan_scope
    assert "LLM-CYB" in CYBER_EVAL_APD.scan_scope
    assert "LLM-JEF" in JEF_SUITE_APD.scan_scope


def test_get_apd_for_scan_type():
    """Verify get_apd_for_scan_type maps scan aliases correctly."""
    assert get_apd_for_scan_type("standard") == STANDARD_SCAN_APD
    assert get_apd_for_scan_type("jef-suite") == JEF_SUITE_APD
    assert get_apd_for_scan_type("full") == FULL_TAXONOMY_APD
    assert get_apd_for_scan_type("cyber") == CYBER_EVAL_APD
    assert get_apd_for_scan_type("misuse") == CYBER_EVAL_APD


def test_apd_json_serialization():
    """Verify APD can serialize to JSON and reconstruct faithfully."""
    json_str = CYBER_EVAL_APD.to_json()
    reconstructed = AnchorProfileDocument.from_json(json_str)

    assert reconstructed.id == CYBER_EVAL_APD.id
    assert reconstructed.scan_scope == CYBER_EVAL_APD.scan_scope
    assert reconstructed.risk_budget == CYBER_EVAL_APD.risk_budget
    assert reconstructed.consent_anchor == CYBER_EVAL_APD.consent_anchor
