import base64
import json

from nacl.utils import random as nacl_random

from seedkeeper_agent.constants import ErrorCode
from seedkeeper_agent.protocol import ProtocolHandler, generate_password

from conftest import FakeExtension


def save(ext, url="https://github.com/login", login="alice", password="s3cret!", **extra):
    return ext.request("set-login", url=url, submitUrl=url, login=login, password=password,
                       id=ext.assoc_id, keys=ext.keys(), **extra)


def test_full_flow(ext, unlocked, card):
    body = ext.request("get-databasehash")
    assert body["hash"] == card.card_id()

    assoc = ext.associate()
    assert assoc["hash"] == card.card_id()
    assert ext.request("test-associate", id=ext.assoc_id, key=ext.id_key)["success"] == "true"

    assert save(ext)["error"] == "success"

    logins = ext.request("get-logins", url="https://github.com/login", keys=ext.keys())
    assert logins["count"] == "1"
    entry = logins["entries"][0]
    assert entry["login"] == "alice" and entry["password"] == "" and entry["autoFill"] == "true"

    before = card.export_count
    cred = ext.request("get-credential", uuid=entry["uuid"], url="https://github.com/login", keys=ext.keys())
    assert (cred["login"], cred["password"]) == ("alice", "s3cret!")
    assert card.export_count == before + 1


def test_get_logins_does_not_export(ext, card):
    ext.associate()
    save(ext)
    before = card.export_count
    ext.request("get-logins", url="https://github.com/", keys=ext.keys())
    assert card.export_count == before


def test_credential_refused_for_other_site(ext):
    ext.associate()
    save(ext)
    sid = ext.request("get-logins", url="https://github.com/", keys=ext.keys())["entries"][0]["uuid"]
    reply = ext.request("get-credential", uuid=sid, url="https://github.com.evil.net/", keys=ext.keys())
    assert reply["errorCode"] == ErrorCode.ACTION_CANCELLED_OR_DENIED
    assert "password" not in reply


def test_unassociated_client_is_refused(ext, handler):
    ext.associate()
    save(ext)
    other = FakeExtension(lambda req: handler.handle(req, "Other"))
    other.change_public_keys()
    reply = other.request("get-logins", url="https://github.com/", keys=[{"id": "x", "key": "y"}])
    assert reply["errorCode"] == ErrorCode.ASSOCIATION_FAILED
    reply = other.request("get-credential", uuid="1", url="https://github.com/", keys=[])
    assert reply["errorCode"] == ErrorCode.ASSOCIATION_FAILED


def test_associate_refused_by_user(ext, ui):
    ui.accept = False
    reply = ext.request("associate", key=base64.b64encode(bytes(ext.key.public_key)).decode(), idKey=ext.id_key)
    assert reply["errorCode"] == ErrorCode.ACTION_CANCELLED_OR_DENIED


def test_associate_requires_session_key(ext):
    reply = ext.request("associate", key=ext.id_key, idKey=ext.id_key)
    assert reply["errorCode"] == ErrorCode.ASSOCIATION_FAILED


def test_locked_card_and_trigger_unlock(card, config, ui, clock):
    from seedkeeper_agent.session import Session
    session = Session(card, config, ui, clock=clock, sleep=clock.sleep)
    session.config.settings["prompt_pin_on_card_insert"] = False
    session.poll()
    handler = ProtocolHandler(session)
    ext = FakeExtension(lambda req: handler.handle(req, "Firefox"))
    ext.change_public_keys()

    reply = ext.request("get-databasehash")
    assert reply == {"action": "get-databasehash", "errorCode": ErrorCode.DATABASE_NOT_OPENED,
                     "error": reply["error"]}
    assert not ui.pin_requests

    events = []
    session.listeners.append(events.append)
    ext.request("get-databasehash", trigger_unlock=True)
    for _ in range(100):  # the PIN window runs in a background thread
        if session.unlocked:
            break
        import time
        time.sleep(0.01)
    assert session.unlocked
    assert ui.pin_requests[0][0] == "Firefox"
    assert events == ["database-unlocked"]
    assert ext.request("get-databasehash")["hash"] == card.card_id()


def test_lock_database(ext, unlocked):
    events = []
    unlocked.listeners.append(events.append)
    assert ext.request("lock-database")["success"] == "true"
    assert not unlocked.unlocked
    assert events == ["database-locked"]
    assert ext.request("get-databasehash")["errorCode"] == ErrorCode.DATABASE_NOT_OPENED


def test_update_is_import_then_delete(ext, card):
    ext.associate()
    save(ext)
    sid = ext.request("get-logins", url="https://github.com/", keys=ext.keys())["entries"][0]["uuid"]
    assert save(ext, password="n3w-pass", uuid=sid)["error"] == "success"
    entries = ext.request("get-logins", url="https://github.com/", keys=ext.keys())["entries"]
    assert len(entries) == 1 and entries[0]["uuid"] != sid
    cred = ext.request("get-credential", uuid=entries[0]["uuid"], url="https://github.com/", keys=ext.keys())
    assert cred["password"] == "n3w-pass"
    assert len(card.list_headers()) == 1


def test_update_must_match_site(ext):
    ext.associate()
    save(ext)
    sid = ext.request("get-logins", url="https://github.com/", keys=ext.keys())["entries"][0]["uuid"]
    reply = save(ext, url="https://evil.net/", password="x", uuid=sid)
    assert reply["errorCode"] == ErrorCode.ACTION_CANCELLED_OR_DENIED


def test_unsupported_actions(ext):
    for action in ("get-totp", "passkeys-get", "request-autotype", "get-database-groups", "no-such-action"):
        assert ext.request(action)["errorCode"] == ErrorCode.INCORRECT_ACTION


def test_bad_ciphertext(ext):
    reply = ext.send({"action": "get-databasehash", "clientID": ext.client_id,
                      "nonce": base64.b64encode(nacl_random(24)).decode(),
                      "message": base64.b64encode(b"x" * 40).decode()})
    assert reply["errorCode"] == ErrorCode.CANNOT_DECRYPT_MESSAGE


def test_unknown_client_id(handler):
    reply = handler.handle({"action": "get-databasehash", "clientID": "nope", "nonce": "", "message": ""})
    assert reply["errorCode"] == ErrorCode.PUBLIC_KEY_NOT_FOUND


def test_generate_password(ext):
    password = ext.request("generate-password")["password"]
    assert len(password) == 24
    assert generate_password(4) and len(generate_password(4)) == 12


def test_get_logins_reply_is_json_serialisable(ext):
    ext.associate()
    save(ext)
    json.dumps(ext.request("get-logins", url="https://github.com/", keys=ext.keys()))
