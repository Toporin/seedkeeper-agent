import threading
import time

import pytest

from seedkeeper_agent.card import WrongPin
from seedkeeper_agent.constants import SECRET_TYPE_PASSWORD, ErrorCode
from seedkeeper_agent.secret_format import SUBTYPE_LABEL_WITH_META, LabelMeta, encode_label, encode_password
from seedkeeper_agent.session import STATE_LOCKED, STATE_NO_CARD, STATE_UNLOCKED, AgentError, Session
from seedkeeper_agent.ui import ScriptedUserInterface


def add(card, login="bob", url="example.org", password="pw", descriptor=""):
    """A Password secret with subtype 0x01, as the agent saves them."""
    sid, _ = card.import_secret(SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META,
                                encode_label(LabelMeta(descriptor, login, url)), encode_password(password))
    return sid


def add_raw(card, secret_type, subtype, label: bytes, data: bytes):
    sid, _ = card.import_secret(secret_type, subtype, label, data)
    return sid


def relock(session, card):
    session.lock("test")
    session.unlock_with_pin("1234")


def test_states(card, config, ui, clock):
    session = Session(card, config, ui, clock=clock, sleep=clock.sleep)
    config.settings["prompt_pin_on_card_insert"] = False
    card.remove()
    session.poll()
    assert session.state == STATE_NO_CARD
    card.insert()
    session.poll()
    assert session.state == STATE_LOCKED
    with pytest.raises(WrongPin) as exc:
        session.unlock_with_pin("0000")
    assert exc.value.tries_left == 4
    session.unlock_with_pin("1234")
    assert session.state == STATE_UNLOCKED

    events = []
    session.listeners.append(events.append)
    card.remove()
    session.poll()
    assert session.state == STATE_NO_CARD
    assert events == ["database-locked"]
    with pytest.raises(AgentError):
        session.find_logins("https://example.org/", None)


def test_idle_timeout(unlocked, clock):
    clock.now += 15 * 60 + 1
    unlocked.poll()
    assert unlocked.state == STATE_LOCKED


def test_lock_when_browsers_closed(unlocked, clock):
    unlocked.set_client_count(1)
    unlocked.set_client_count(0)
    clock.now += 5
    unlocked.poll()
    assert unlocked.unlocked
    clock.now += 6
    unlocked.poll()
    assert not unlocked.unlocked


def test_only_password_entries_with_label_meta_are_indexed(unlocked, card):
    sid = add(card, login="alice@example.org", url="example.org", descriptor="Example")
    # Deprecated: default subtype, login and url inside the secret, free label or sk: label
    add_raw(card, SECRET_TYPE_PASSWORD, 0x00, b"sk:example.org|bob", b"\x02pw\x03bob\x13https://example.org")
    add_raw(card, SECRET_TYPE_PASSWORD, 0x00, b"Bob's login", b"\x02pw\x03bob\x13https://example.org")
    # Subtype 0x01 but no website, a malformed label, or another secret type
    add(card, login="carol", url="")
    add_raw(card, SECRET_TYPE_PASSWORD, SUBTYPE_LABEL_WITH_META, b"example.org", encode_password("pw"))
    add_raw(card, 0x10, SUBTYPE_LABEL_WITH_META, encode_label(LabelMeta("", "dan", "example.org")), b"\x01x")
    before = card.export_count
    relock(unlocked, card)

    assert card.export_count == before  # the index comes from the headers alone
    assert unlocked.find_logins("https://example.org/", None) == [{
        "sid": sid, "login": "alice@example.org", "name": "Example", "rank": 100, "autoFill": True, "warnings": []}]


def test_name_defaults_to_the_site(unlocked, card):
    add(card, url="xn--bcher-kva.example")
    relock(unlocked, card)
    assert unlocked.find_logins("https://xn--bcher-kva.example/", None)[0]["name"] == \
        "bücher.example (xn--bcher-kva.example)"


def test_label_changed_since_unlock_is_refused(unlocked, card):
    sid = add(card)
    relock(unlocked, card)
    card.relabel(sid, encode_label(LabelMeta("", "bob", "evil.net")))
    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert exc.value.code == ErrorCode.ACTION_CANCELLED_OR_DENIED


def test_fingerprint_mismatch_is_refused(unlocked, card):
    sid = add(card)
    relock(unlocked, card)
    card.tamper(sid, encode_password("other"))
    with pytest.raises(AgentError):
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")


def test_several_domains_and_wildcard_in_url(unlocked, card):
    sid = add(card, url="example.org *.example.net")
    relock(unlocked, card)
    for page in ("https://example.org/", "https://login.example.net/"):
        assert unlocked.get_credential(sid, page, None, manual=False, requester="t").password == "pw"


def test_get_credential_returns_login_from_the_card(unlocked, card):
    sid = add(card, login="alice@example.org")
    relock(unlocked, card)
    credential = unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert (credential.login, credential.password) == ("alice@example.org", "pw")


def test_manual_only_needs_manual_request_and_warning(unlocked, card, ui):
    sid = add(card)
    relock(unlocked, card)
    with pytest.raises(AgentError):
        unlocked.get_credential(sid, "http://example.org/", None, manual=False, requester="t")
    ui.confirmations.clear()
    secret = unlocked.get_credential(sid, "http://example.org/", None, manual=True, requester="t")
    assert secret.password == "pw"
    assert ui.confirmations[-1][2] is True  # shown as a warning


def test_approval_first_fill_remembered(unlocked, card, ui):
    sid = add(card)
    relock(unlocked, card)
    unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert len(ui.confirmations) == 1


def test_approval_denied(unlocked, card, ui):
    sid = add(card)
    relock(unlocked, card)
    ui.accept = False
    with pytest.raises(AgentError):
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")


def test_rate_limit(unlocked, card, clock):
    sid = add(card)
    relock(unlocked, card)
    unlocked.config.settings["export_burst_limit"] = 3
    start = clock.now
    for _ in range(3):
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert clock.now - start >= 2  # at least 1 s between exports
    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert "Too many password requests" in exc.value.message and "minute" in exc.value.message
    with pytest.raises(AgentError):
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    # one notification per burst, not one per refused request
    assert [t for t, _ in unlocked.ui.notifications] == ["Too many password requests"]

    clock.now += 301  # the burst window has passed
    unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")


def test_failed_exports_do_not_count_towards_the_burst_limit(unlocked, card, monkeypatch):
    # Reported: 30 exports failing with "card was reset" tripped the burst limit
    from seedkeeper_agent.card import CardError
    sid = add(card)
    relock(unlocked, card)
    unlocked.config.settings["export_burst_limit"] = 3
    real_export = card.export_secret

    def failing_export(sid):
        raise CardError("transient failure")
    monkeypatch.setattr(card, "export_secret", failing_export)
    for _ in range(5):
        with pytest.raises(AgentError):
            unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    monkeypatch.setattr(card, "export_secret", real_export)
    assert unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t").password == "pw"
    assert unlocked.ui.notifications == []


def test_card_reset_by_another_program_locks_and_asks_for_the_pin(unlocked, card, ui):
    # Reported: after Satochip-Utils opened the card, every fill failed with "Card was reset"
    sid = add(card)
    relock(unlocked, card)
    card.reset_by_other_program()
    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert exc.value.code == ErrorCode.DATABASE_NOT_OPENED
    assert "reset by another program" in exc.value.message
    assert wait_until(lambda: unlocked.unlocked)  # PIN prompt opened (scripted UI answers it)
    assert ui.pin_requests[-1][0] == "Card reset by another program"
    assert unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t").password == "pw"


def test_card_session_reset_locks(unlocked, card):
    sid = add(card)
    relock(unlocked, card)
    card.logout()  # e.g. another program selected the applet
    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(sid, "https://example.org/", None, manual=False, requester="t")
    assert exc.value.code == ErrorCode.DATABASE_NOT_OPENED
    assert unlocked.state == STATE_LOCKED


class WaitingUI(ScriptedUserInterface):
    """PIN prompt that stays open (like an unanswered window) until cancelled or answered."""

    def __init__(self):
        super().__init__()
        self.answer = threading.Event()
        self.closed = []

    def ask_pin(self, requester, tries_left, error="", cancel=None):
        self.pin_requests.append(requester)
        while not self.answer.is_set():
            if cancel is not None and cancel.is_set():
                self.closed.append(requester)
                return None
            time.sleep(0.01)
        return "1234"


def wait_until(predicate, timeout=3):
    end = time.time() + timeout
    while not predicate() and time.time() < end:
        time.sleep(0.01)
    return predicate()


def test_reinsertion_prompts_again_when_previous_prompt_was_left_open(card, config, clock):
    # Reported on a real card: after resume, a PIN prompt was left unanswered; removing and
    # reinserting the card then never prompted again.
    ui = WaitingUI()
    session = Session(card, config, ui, clock=clock, sleep=clock.sleep)
    session.poll()  # card present: first prompt
    assert wait_until(lambda: len(ui.pin_requests) == 1)

    card.remove()
    session.poll()
    assert wait_until(lambda: ui.closed == ["Card inserted"])  # stale prompt closed

    card.insert()
    session.poll()
    assert wait_until(lambda: len(ui.pin_requests) == 2)  # fresh prompt
    ui.answer.set()
    assert wait_until(lambda: session.unlocked)


def test_pin_typed_for_a_removed_card_is_not_used(card, config, clock):
    ui = WaitingUI()
    session = Session(card, config, ui, clock=clock, sleep=clock.sleep)
    session.poll()
    assert wait_until(lambda: len(ui.pin_requests) == 1)
    card.remove()
    session.poll()
    ui.answer.set()
    time.sleep(0.1)
    assert not session.unlocked and card.pin_tries_left() == card.MAX_TRIES


def test_list_stored_accounts(unlocked, card, ui):
    from seedkeeper_agent.ui import StoredAccount
    unlocked.save_login("https://github.com/login", "alice", "s3cret!", None, "t")
    # added by another program after unlock, and secrets that are not listed
    card.import_secret(0x90, SUBTYPE_LABEL_WITH_META, encode_label(LabelMeta("Mail", "bob", "mail.example.com")),
                       encode_password("pw"))
    card.import_secret(0x90, 0x00, b"old format", b"\x02pw")
    card.generate_master_password("master", b"", 64, 0x01)
    exports = card.export_count
    unlocked.show_stored_accounts()
    [accounts] = ui.shown_stored
    fingerprints = {h.meta.login: h.fingerprint for h in card.list_headers() if h.meta}
    assert accounts == [StoredAccount("github.com", "alice", fingerprints["alice"]),
                        StoredAccount("mail.example.com", "bob", fingerprints["bob"])]
    assert card.export_count == exports  # headers only
    [memory] = ui.shown_memory
    assert memory == card.memory_status() and memory["nb_secrets"] == 4
    assert 0 < memory["free_memory"] < memory["total_memory"]

    unlocked.lock("test")
    unlocked.show_stored_accounts()
    assert ui.notifications[-1] == ("Stored password accounts", "Unlock the card first.")
    assert len(ui.shown_stored) == 1
