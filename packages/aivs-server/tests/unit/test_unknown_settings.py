"""An AIVS_ variable that names no setting stops the instance, outside dev.

pydantic-settings ignores environment variables that match no field, and
``extra="forbid"`` does not change that (it governs keyword arguments). So a
misspelled security setting started cleanly at its default, and the comment
beside ``extra="forbid"`` said the opposite (T17, by experiment).
"""

from __future__ import annotations

import os

import pytest

from aivs_server.config import (
    NAMES_FOR_OTHER_TOOLS,
    ConfigurationError,
    Settings,
    get_settings,
    refuse_unknown_settings,
    unknown_setting_names,
)
from tests.conftest import (
    TEST_ATTRIBUTION_KEY_FILE,
    TEST_CA_CERT_FILE,
    TEST_DATABASE_URL,
    TEST_MEMBER_DATABASE_URL,
    TEST_PROXY_SECRET,
    TEST_SECRET_KEY_FILE,
    TEST_SESSION_SECRET,
)

TYPO = "AIVS_DETECTION_QUARANTINE_POLCY"


@pytest.mark.requirement("NFR-S15")
def test_a_misspelled_setting_is_named_and_its_value_is_not():
    with pytest.raises(ConfigurationError) as caught:
        refuse_unknown_settings("production", {TYPO: "enforce-SECRET-LOOKING"})
    assert TYPO in str(caught.value)
    assert "SECRET-LOOKING" not in str(caught.value)


@pytest.mark.requirement("NFR-S15")
def test_a_lower_case_name_is_judged_as_the_settings_read_it():
    """pydantic-settings matches names case-insensitively, so this check does too."""
    assert unknown_setting_names({"aivs_log_level": "INFO"}) == []
    assert unknown_setting_names({"aivs_log_levle": "INFO"}) == ["aivs_log_levle"]


@pytest.mark.requirement("NFR-S15")
@pytest.mark.parametrize("environment", ["test", "staging", "production"])
def test_every_environment_but_dev_refuses_it(environment):
    with pytest.raises(ConfigurationError):
        refuse_unknown_settings(environment, {TYPO: "enforce"})


def test_dev_starts_with_it():
    refuse_unknown_settings("dev", {TYPO: "enforce"})


def test_every_setting_and_every_other_tools_name_is_known():
    """The pair for the refusals: what the app and its tools read is never a typo,
    and names outside the AIVS_ prefix are none of this check's business."""
    environ = {f"AIVS_{name.upper()}": "x" for name in Settings.model_fields}
    environ |= dict.fromkeys(NAMES_FOR_OTHER_TOOLS, "x")
    environ["PATH"] = "/usr/bin"
    assert unknown_setting_names(environ) == []
    refuse_unknown_settings("production", environ)


@pytest.mark.requirement("NFR-S15")
def test_the_process_settings_refuse_it(monkeypatch):
    """Through get_settings, which every caller in the application uses."""
    for name in [name for name in os.environ if name.startswith("AIVS_")]:
        monkeypatch.delenv(name)  # whatever the shell running the suite exported
    for name, value in {
        "AIVS_ENVIRONMENT": "test",
        "AIVS_PUBLIC_BASE_URL": "https://aivs.test",
        "AIVS_DATABASE_URL": TEST_DATABASE_URL,
        "AIVS_MEMBER_DATABASE_URL": TEST_MEMBER_DATABASE_URL,
        "AIVS_PROXY_SHARED_SECRET": TEST_PROXY_SECRET,
        "AIVS_SESSION_SECRET": TEST_SESSION_SECRET,
        "AIVS_SECRET_ENCRYPTION_KEY_FILE": str(TEST_SECRET_KEY_FILE),
        "AIVS_ATTRIBUTION_KEY_FILE": str(TEST_ATTRIBUTION_KEY_FILE),
        "AIVS_ISSUING_CA_CERTIFICATE_FILE": str(TEST_CA_CERT_FILE),
        "AIVS_TRUSTED_PROXY_CIDRS": '["127.0.0.1/32"]',
    }.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    try:
        assert get_settings().environment == "test", "the complete configuration starts"
        get_settings.cache_clear()
        monkeypatch.setenv(TYPO, "enforce")
        with pytest.raises(ConfigurationError, match=TYPO):
            get_settings()
    finally:
        get_settings.cache_clear()
