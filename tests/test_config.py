"""Config: validation and the changes made by the Settings window."""

import json

import pytest

from seedkeeper_agent.config import DEFAULT_SETTINGS, SETTING_HINTS, Config, validate_settings


def test_every_setting_has_a_hint():
    assert set(SETTING_HINTS) == set(DEFAULT_SETTINGS)


@pytest.mark.parametrize("key, value", [
    ("approval_mode", "sometimes"), ("idle_timeout_minutes", -1), ("idle_timeout_minutes", True),
    ("prompt_pin_on_card_insert", 1), ("nostr_relays", ["https://relay.example"]), ("nostr_relays", "wss://a"),
])
def test_invalid_settings_are_refused(key, value):
    with pytest.raises(ValueError):
        validate_settings(dict(DEFAULT_SETTINGS, **{key: value}))


def test_apply_saves_settings_and_clears_what_is_asked(tmp_path):
    config = Config(tmp_path / "config.json")
    config.add_association("card", "firefox", "key", "Firefox")
    config.set_approval("card", "0a1b2c3d", "example.com", "allow")
    config.apply(dict(DEFAULT_SETTINGS, idle_timeout_minutes=5, export_min_interval_seconds=2),
                 clear_approvals=True)
    saved = json.loads((tmp_path / "config.json").read_text())
    assert saved["settings"]["idle_timeout_minutes"] == 5
    assert saved["settings"]["export_min_interval_seconds"] == 2.0
    assert saved["approvals"] == {} and config.approval_count() == 0
    assert config.association_count() == 1
    with pytest.raises(ValueError):
        config.apply(dict(DEFAULT_SETTINGS, approval_mode="sometimes"), clear_associations=True)
    assert config.association_count() == 1 and config.settings["idle_timeout_minutes"] == 5  # unchanged
