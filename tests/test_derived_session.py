import pytest

from seedkeeper_agent import derivation, derived_store, nostr_sync
from seedkeeper_agent.constants import EXPORT_SECURE_ONLY, ErrorCode
from seedkeeper_agent.derived_index import DEDICATED_LABEL, entry_id
from seedkeeper_agent.derived_store import DerivedEntry
from seedkeeper_agent.session import AgentError
from seedkeeper_agent.ui import GeneratorChoice, describe_sync

URL = "https://www.example.com/signup"


def derived(login="alice", counter=None, ptype=15, length=16):
    def answer(request):
        return GeneratorChoice(derived=True, login=login, counter=request.counter if counter is None else counter,
                               ptype=ptype, length=length)
    return answer


def masters(card):
    return [h for h in card.list_headers() if h.type == 0x91]


def expected(card, domain, login, counter=0, ptype=15, length=16):
    master = masters(card)[0]
    _, data = card._secrets[master.sid]
    raw = derivation.hmac_derive(data[1:], derivation.build_salt(domain, login, counter))
    return derivation.render(raw, ptype, length)


def relock(session):
    session.lock("test")
    session.unlock_with_pin("1234")


def test_random_by_default(unlocked, card):
    assert unlocked.generate_password(URL, "alice", "t") is None
    assert masters(card) == []  # nothing created for a random password


def test_random_password_chosen_in_the_generator(unlocked, card, ui):
    unlocked.config.settings["password_generator_length"] = 200  # proposed length kept within 4-64
    ui.generator = lambda request: GeneratorChoice(derived=False, password="edited by the user")
    assert unlocked.generate_password(URL, "alice", "t") == "edited by the user"
    assert ui.generator_requests[-1].random_length == 64
    assert masters(card) == []
    unlocked.save_login(URL, "alice", "edited by the user", None, "t")  # stored on the card, no question
    assert ui.choices == [] and isinstance(unlocked.find_logins(URL, None)[0]["sid"], int)
    ui.generator = lambda request: GeneratorChoice(derived=False, password="x" * 256)
    with pytest.raises(AgentError):
        unlocked.generate_password(URL, "alice", "t")


def test_generate_save_and_fill_derived(unlocked, card, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    assert password == expected(card, "example.com", "alice")
    [master] = masters(card)
    assert master.label == DEDICATED_LABEL.encode() and master.export_rights == 0x01
    assert ui.generator_requests[-1].master_exists is False

    exports = card.export_count
    assert unlocked.save_login(URL, "alice", password, None, "t") == "created"
    assert "derived" in ui.choices[-1][2][0].lower()
    assert len(card.list_headers()) == 1  # no Password secret: only the master password
    assert card.export_count == exports
    path = derived_store.store_path(unlocked.config.path.parent, master.fingerprint)
    assert path.exists()

    relock(unlocked)  # parameters come back from the encrypted file
    [found] = unlocked.find_logins("https://login.example.com/", None)
    assert found["sid"] == entry_id(master.fingerprint, "example.com", "alice")
    assert (found["login"], found["name"], found["rank"]) == ("alice", "example.com (derived)", 50)
    credential = unlocked.get_credential(found["sid"], "https://example.com/", None, manual=False, requester="t")
    assert (credential.login, credential.password) == ("alice", password)

    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(found["sid"], "https://example.org/", None, manual=False, requester="t")
    assert exc.value.code == ErrorCode.ACTION_CANCELLED_OR_DENIED


def test_master_password_created_once(unlocked, card, ui):
    ui.generator = derived()
    unlocked.generate_password(URL, "alice", "t")
    relock(unlocked)
    unlocked.generate_password("https://other.org/", "bob", "t")
    assert len(masters(card)) == 1
    assert ui.generator_requests[-1].master_exists is True


def test_new_password_for_saved_login_uses_next_counter(unlocked, card, ui):
    ui.generator = derived()
    first = unlocked.generate_password(URL, "alice", "t")
    unlocked.save_login(URL, "alice", first, None, "t")
    eid = unlocked.find_logins(URL, None)[0]["sid"]

    ui.generator = derived(ptype=0, length=12)
    second = unlocked.generate_password(URL, "alice", "t")
    request = ui.generator_requests[-1]
    assert (request.counter, request.existing) == (1, True)
    assert len(second.split()) == 12 and second == expected(card, "example.com", "alice", 1, 0, 12)
    assert unlocked.save_login(URL, "alice", second, eid, "t") == "updated"
    [found] = unlocked.find_logins(URL, None)
    assert found["sid"] == eid
    assert unlocked.get_credential(eid, URL, None, manual=False, requester="t").password == second


def test_choose_standard_stores_on_card(unlocked, card, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    ui.choice = 1
    unlocked.save_login(URL, "alice", password, None, "t")
    [entry] = unlocked.find_logins(URL, None)
    assert isinstance(entry["sid"], int)
    assert unlocked.get_credential(entry["sid"], URL, None, manual=False, requester="t").password == password


def test_cancelled_choice_saves_nothing(unlocked, card, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    ui.choice = None
    with pytest.raises(AgentError):
        unlocked.save_login(URL, "alice", password, None, "t")
    assert unlocked.find_logins(URL, None) == []


def test_choice_only_for_the_generated_password(unlocked, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    unlocked.save_login(URL, "bob", password, None, "t")  # another login: not the derived password
    unlocked.save_login(URL, "alice", "typed by hand", None, "t")
    assert ui.choices == []
    assert all(isinstance(e["sid"], int) for e in unlocked.find_logins(URL, None))


def test_card_entry_replaced_by_derived(unlocked, card, ui):
    unlocked.save_login(URL, "alice", "old password", None, "t")
    old_sid = unlocked.find_logins(URL, None)[0]["sid"]
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    assert unlocked.save_login(URL, "alice", password, old_sid, "t") == "updated"
    [entry] = unlocked.find_logins(URL, None)
    assert isinstance(entry["sid"], str)
    assert old_sid not in [h.sid for h in card.list_headers()]


def test_derived_entry_replaced_by_card_entry(unlocked, card, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    unlocked.save_login(URL, "alice", password, None, "t")
    eid = unlocked.find_logins(URL, None)[0]["sid"]
    unlocked.save_login(URL, "alice", "typed by hand", eid, "t")
    [entry] = unlocked.find_logins(URL, None)
    assert isinstance(entry["sid"], int)
    relock(unlocked)
    assert len(unlocked.find_logins(URL, None)) == 1
    # the derived entry is kept as deleted, with a higher counter, so that sync does not bring it back
    fp = masters(card)[0].fingerprint
    record = unlocked.derived.stores[fp].record("example.com", "alice")
    assert record.deleted and record.counter == 1
    assert unlocked.list_derived_accounts()[0].entries == []
    # a new derived password for this login goes on from that counter
    ui.generator = derived()
    unlocked.generate_password(URL, "alice", "t")
    request = ui.generator_requests[-1]
    assert (request.counter, request.existing) == (2, False)


def test_counter_must_go_up(unlocked, card, ui):
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    ui.generator = derived(counter=0, length=20)  # the same counter with another length
    with pytest.raises(AgentError) as error:
        unlocked.generate_password(URL, "alice", "t")
    assert "counter above 0" in error.value.message
    assert ui.notifications[-1][0] == "Derived password not generated"
    ui.generator = derived(counter=0)  # the same password again is allowed
    assert unlocked.generate_password(URL, "alice", "t") == expected(card, "example.com", "alice")


def test_derived_fill_asks_approval_and_is_rate_limited(unlocked, ui, clock):
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    unlocked.config.approvals.clear()
    eid = unlocked.find_logins(URL, None)[0]["sid"]
    ui.accept = False
    with pytest.raises(AgentError):
        unlocked.get_credential(eid, URL, None, manual=False, requester="t")
    ui.accept = True
    unlocked.config.settings["export_burst_limit"] = 2
    unlocked._export_times.clear()
    for _ in range(2):
        unlocked.get_credential(eid, URL, None, manual=False, requester="t")
    with pytest.raises(AgentError) as exc:
        unlocked.get_credential(eid, URL, None, manual=False, requester="t")
    assert "Too many" in exc.value.message


def test_http_page_is_manual_only(unlocked, ui):
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    [entry] = unlocked.find_logins("http://example.com/", None)
    assert entry["autoFill"] is False
    with pytest.raises(AgentError):
        unlocked.get_credential(entry["sid"], "http://example.com/", None, manual=False, requester="t")


def test_master_password_that_cannot_be_derived(unlocked, card, ui):
    card.generate_master_password(DEDICATED_LABEL, b"", 64, EXPORT_SECURE_ONLY)
    relock(unlocked)
    ui.generator = derived()
    with pytest.raises(AgentError) as exc:
        unlocked.generate_password(URL, "alice", "t")
    assert "export rights" in exc.value.message
    assert len(masters(card)) == 1


def test_unreadable_file_is_never_overwritten(unlocked, card, ui):
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    fp = masters(card)[0].fingerprint
    path = derived_store.store_path(unlocked.config.path.parent, fp)
    raw = path.read_bytes()
    damaged = raw[:-1] + bytes([raw[-1] ^ 1])  # flip a bit of the GCM tag
    path.write_bytes(damaged)
    relock(unlocked)
    assert unlocked.unlocked and unlocked.find_logins(URL, None) == []
    assert any("Derived passwords unavailable" == n[0] for n in ui.notifications)
    with pytest.raises(AgentError):
        unlocked.generate_password(URL, "bob", "t")
    assert path.read_bytes() == damaged


def test_store_of_another_master_password(unlocked, card):
    """Any master password with a store file is used, e.g. one shared from another card."""
    sid, fp = card.generate_master_password("my own", b"", 64, 0x01)
    _, data = card._secrets[sid]
    key = derivation.hmac_derive(data[1:], derivation.STORE_KEY_SALT)[:32]
    store = derived_store.DerivedStore(fp)
    store.put(DerivedEntry("example.com", "carol", 4, 3, 10))
    derived_store.save_file(derived_store.store_path(unlocked.config.path.parent, fp), store, key)
    relock(unlocked)
    [entry] = unlocked.find_logins(URL, None)
    password = unlocked.get_credential(entry["sid"], URL, None, manual=False, requester="t").password
    raw = derivation.hmac_derive(data[1:], derivation.build_salt("example.com", "carol", 4))
    assert password == derivation.render(raw, 3, 10)


def test_lock_forgets_derived_state(unlocked, ui):
    ui.generator = derived()
    password = unlocked.generate_password(URL, "alice", "t")
    unlocked.lock("test")
    assert not unlocked.derived.stores and not unlocked.derived.store_keys and not unlocked._pending
    unlocked.unlock_with_pin("1234")
    unlocked.save_login(URL, "alice", password, None, "t")  # no longer a pending derived password
    assert ui.choices == []


def test_sync_merges_and_publishes(unlocked, card, ui, monkeypatch):
    published = []
    remote = {}
    monkeypatch.setattr(nostr_sync, "available", lambda: True)
    monkeypatch.setattr(nostr_sync, "get", lambda key, relays: fetched(remote.get(key), relays))
    monkeypatch.setattr(nostr_sync, "put", lambda key, blob, relays, created_at=None: published.append(
        (key, blob, created_at)) or nostr_sync.Published(list(relays), EVENT_ID, PUBKEY))
    monkeypatch.setattr("threading.Thread.start", lambda self: None)  # run syncs by hand
    unlocked.config.settings["nostr_sync"] = True

    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    fp = masters(card)[0].fingerprint
    store_key, sync_key = unlocked.derived.store_keys[fp], unlocked.derived.sync_keys[fp]
    _, data = card._secrets[masters(card)[0].sid]
    assert sync_key == derivation.hmac_derive(data[1:], derivation.SYNC_KEY_SALT)[:32]

    # another device added bob and changed alice's password
    other = derived_store.DerivedStore(fp)
    other.put(DerivedEntry("example.com", "alice", 3))
    other.put(DerivedEntry("example.com", "bob"))
    remote[sync_key] = (derived_store.seal(other, store_key), 2_000_000_000)
    unlocked.sync_store(fp, store_key, sync_key, unlocked._generation)
    store = unlocked.derived.stores[fp]
    assert store.get("example.com", "alice").counter == 3 and store.get("example.com", "bob")
    assert published == []  # the relays already have the merged result

    store.put(DerivedEntry("example.com", "carol"))
    unlocked.sync_store(fp, store_key, sync_key, unlocked._generation)
    [(key, blob, created_at)] = published
    assert key == sync_key and created_at == 2_000_000_001
    assert derived_store.unseal(fp, store_key, blob) == store

    # a copy that cannot be read is never overwritten
    published.clear()
    remote[sync_key] = (b"ZENC\x01" + bytes.fromhex(fp) + bytes(40), 1)
    unlocked.sync_store(fp, store_key, sync_key, unlocked._generation)
    assert published == []
    # a sync from before a lock does nothing
    remote.clear()
    unlocked.sync_store(fp, store_key, sync_key, unlocked._generation - 1)
    assert published == []


EVENT_ID, PUBKEY = "ab" * 32, "cd" * 32


def fetched(copy, relays):
    """(blob, created_at) stored by the fake relays, as nostr_sync.get() returns it."""
    return None if copy is None else nostr_sync.Fetched(copy[0], copy[1], EVENT_ID, PUBKEY, list(relays)[:1])


def sync_setup(unlocked, monkeypatch):
    """Fake relays: returns (remote copies by sync key, published events)."""
    remote, published = {}, []
    monkeypatch.setattr(nostr_sync, "available", lambda: True)
    monkeypatch.setattr(nostr_sync, "get", lambda key, relays: fetched(remote.get(key), relays))

    def put(key, blob, relays, created_at=None):
        published.append((key, blob, created_at))
        remote[key] = (blob, created_at)
        return nostr_sync.Published(list(relays)[:2], EVENT_ID, PUBKEY)  # two relays accept it
    monkeypatch.setattr(nostr_sync, "put", put)
    return remote, published


def test_sync_now(unlocked, card, ui, monkeypatch, caplog):
    caplog.set_level("INFO", logger="seedkeeper_agent.session")
    remote, published = sync_setup(unlocked, monkeypatch)
    assert not unlocked.config.settings["nostr_sync"]  # no automatic sync by default
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    assert published == []

    unlocked.show_sync()
    [report] = ui.sync_reports
    fp = masters(card)[0].fingerprint
    assert report.error == "" and report.conflicts == []
    assert report.lines == [f"Master password {fp}: 1 account; no copy on the relays yet; "
                            "published to 2 of 5 relays."]
    relays = unlocked.config.settings["nostr_relays"]
    naddr = nostr_sync.naddr(PUBKEY, relays[:2])  # the relays that accepted the event
    assert report.addresses == [(fp, naddr, "https://njump.me/" + naddr)]
    assert f"Master password {fp}:\n{naddr}\nhttps://njump.me/{naddr}" in describe_sync(report)
    nevent = nostr_sync.nevent(EVENT_ID, relays[:2], PUBKEY)
    assert f"published event {EVENT_ID} (nevent {nevent}, naddr {naddr})" in caplog.text
    assert any("Fetching" in p for p in ui.sync_progress) and any("Publishing" in p for p in ui.sync_progress)
    store_key, sync_key = unlocked.derived.store_keys[fp], unlocked.derived.sync_keys[fp]
    assert derived_store.unseal(fp, store_key, published[0][1]) == unlocked.derived.stores[fp]

    # another device changed alice with the same counter, deleted nothing, and added bob
    other = derived_store.unseal(fp, store_key, remote[sync_key][0])
    other.put(DerivedEntry("example.com", "alice", 0, 7))  # '["alice"]' > '["alice",0,7]' (']' > ',')
    other.put(DerivedEntry("example.com", "bob"))
    remote[sync_key] = (derived_store.seal(other, store_key), 2_000_000_000)
    unlocked.show_sync()
    report = ui.sync_reports[-1]
    assert report.lines == [f"Master password {fp}: 2 accounts; 1 received from the relays; "
                            "published to 2 of 5 relays."]
    assert report.conflicts == ["example.com, login 'alice', counter 0: kept the version of this computer "
                                "(16 characters, a-z A-Z 0-9 symbols) rather than 16 characters, a-z A-Z 0-9."]
    assert unlocked.derived.stores[fp].get("example.com", "alice").ptype == 15
    assert published[-1][2] == 2_000_000_001
    # nothing is remembered about the conflict, and the relays now have the merged copy
    unlocked.show_sync()
    assert ui.sync_reports[-1].conflicts == [] and len(published) == 2
    assert ui.sync_reports[-1].lines[0].endswith("the relays are up to date.")
    # nothing published: the address is the one of the copy fetched
    assert ui.sync_reports[-1].addresses[0][1] == nostr_sync.naddr(PUBKEY, relays[:1])


def test_sync_now_publishes_deletions(unlocked, card, ui, monkeypatch):
    remote, published = sync_setup(unlocked, monkeypatch)
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    unlocked.show_sync()
    eid = unlocked.find_logins(URL, None)[0]["sid"]
    unlocked.save_login(URL, "alice", "typed by hand", eid, "t")  # now a card entry
    unlocked.show_sync()
    fp = masters(card)[0].fingerprint
    copy = derived_store.unseal(fp, unlocked.derived.store_keys[fp], published[-1][1])
    assert copy.get("example.com", "alice") is None and copy.record("example.com", "alice").deleted
    assert len(published) == 2


def test_sync_now_needs_card_packages_and_master_password(unlocked, card, ui, monkeypatch):
    sync_setup(unlocked, monkeypatch)
    unlocked.show_sync()
    assert "no master password on the card" in ui.sync_reports[-1].error

    monkeypatch.setattr(nostr_sync, "available", lambda: False)
    monkeypatch.setattr(nostr_sync, "unavailable_reason", lambda: "No module named 'coincurve._libsecp256k1'")
    unlocked.show_sync()
    error = ui.sync_reports[-1].error
    assert "optional packages" in error and "pip install" in error  # from source: install the extra
    assert "(No module named 'coincurve._libsecp256k1')" in error  # the actual cause
    from seedkeeper_agent import session as session_module
    monkeypatch.setattr(session_module, "is_frozen", lambda: True)
    unlocked.show_sync()
    error = ui.sync_reports[-1].error
    assert "not available in this build" in error and "pip" not in error  # packaged: nothing to install
    assert "coincurve._libsecp256k1" in error
    monkeypatch.setattr(nostr_sync, "available", lambda: True)

    unlocked.lock("test")
    requested = []
    monkeypatch.setattr(unlocked, "request_unlock", lambda requester, force=False: requested.append(requester))
    unlocked.show_sync()
    assert "locked" in ui.sync_reports[-1].error and requested == ["Sync login databases"]

    card.remove()
    unlocked.poll()
    unlocked.show_sync()
    assert "No Seedkeeper card found" in ui.sync_reports[-1].error


def test_sync_window_cancelled(unlocked, ui, monkeypatch):
    remote, published = sync_setup(unlocked, monkeypatch)
    ui.accept = False
    unlocked.show_sync()
    assert ui.sync_reports == [] and published == []
    assert ui.confirmations[-1][0] == "Sync login databases"


def test_list_derived_accounts(unlocked, card, ui):
    assert unlocked.list_derived_accounts() == []  # no master password on the card yet
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    ui.generator = derived(login="bob", ptype=0, length=24)
    unlocked.save_login("https://b.org/", "bob", unlocked.generate_password("https://b.org/", "bob", "t"), None, "t")

    relock(unlocked)  # entries come back from the encrypted file
    exports = card.export_count
    [group] = unlocked.list_derived_accounts()
    assert group.fingerprint == masters(card)[0].fingerprint and group.label == DEDICATED_LABEL and not group.error
    assert group.entries == [DerivedEntry("b.org", "bob", 0, 0, 24), DerivedEntry("example.com", "alice", 0, 15, 16)]
    assert card.export_count == exports  # no password exported or derived for the list

    unlocked.show_derived_accounts()
    assert ui.shown_accounts[-1] == [group]


def test_list_derived_accounts_of_several_master_passwords(unlocked, card):
    sid, fp = card.generate_master_password("my own", b"", 64, 0x01)
    _, data = card._secrets[sid]
    store = derived_store.DerivedStore(fp)
    store.put(DerivedEntry("example.com", "carol", 4, 3, 10))
    key = derivation.hmac_derive(data[1:], derivation.STORE_KEY_SALT)[:32]
    derived_store.save_file(derived_store.store_path(unlocked.config.path.parent, fp), store, key)
    card.generate_master_password(DEDICATED_LABEL, b"", 64, 0x01)  # nothing saved for it yet
    relock(unlocked)
    groups = {g.label: g for g in unlocked.list_derived_accounts()}
    assert groups["my own"].entries == [DerivedEntry("example.com", "carol", 4, 3, 10)]
    assert groups[DEDICATED_LABEL].entries == [] and not groups[DEDICATED_LABEL].error


def test_list_derived_accounts_reports_unreadable_file(unlocked, card, ui):
    ui.generator = derived()
    unlocked.save_login(URL, "alice", unlocked.generate_password(URL, "alice", "t"), None, "t")
    path = derived_store.store_path(unlocked.config.path.parent, masters(card)[0].fingerprint)
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    relock(unlocked)
    [group] = unlocked.list_derived_accounts()
    assert group.entries == [] and "cannot be read" in group.error


def test_list_derived_accounts_needs_the_card_unlocked(unlocked, ui):
    unlocked.lock("test")
    with pytest.raises(AgentError):
        unlocked.list_derived_accounts()
    unlocked.show_derived_accounts()
    assert ui.notifications[-1] == ("Derived password accounts", "Unlock the card first.")
    assert ui.shown_accounts == []


def test_describe_type():
    assert derivation.describe_type(15) == "a-z A-Z 0-9 symbols"
    assert derivation.describe_type(5) == "a-z 0-9"
    assert derivation.describe_type(0) == "BIP39 mnemonic"
    assert derivation.describe_length(0, 12) == "12 words" and derivation.describe_length(7, 20) == "20 characters"
