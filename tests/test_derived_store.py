import json
import os
import zlib

import pytest

from seedkeeper_agent import derived_store as ds
from seedkeeper_agent.derived_store import DerivedEntry, DerivedStore, StoreError

FP = "0a1b2c3d"
KEY = bytes(range(32))


def sample():
    store = DerivedStore(FP)
    store.put(DerivedEntry("example.com", "alice"))
    store.put(DerivedEntry("example.com", "bob", 2, 0, 12))
    store.put(DerivedEntry("example.com", "carol", 0, 7, 20))
    store.put(DerivedEntry("intranet:8080", "", 1))
    return store


def test_compact_json_leaves_out_trailing_defaults():
    data = json.loads(zlib.decompress(sample().serialize()))
    assert data == {"v": 1, "d": {
        "example.com": [["alice"], ["bob", 2, 0], ["carol", 0, 7, 20]],
        "intranet:8080": [["", 1]]}}


def test_roundtrip():
    store = sample()
    assert DerivedStore.deserialize(FP, store.serialize()) == store
    assert ds.unseal(FP, KEY, ds.seal(store, KEY)) == store
    assert store.get("example.com", "bob") == DerivedEntry("example.com", "bob", 2, 0, 12)
    assert len(store.for_domain("example.com")) == 3


def test_file_format():
    blob = ds.seal(sample(), KEY)
    assert blob[:5] == b"ZENC\x01" and blob[5:9] == bytes.fromhex(FP)
    assert ds.blob_fingerprint(blob) == FP
    assert ds.seal(sample(), KEY)[9:21] != blob[9:21]  # fresh nonce


@pytest.mark.parametrize("offset", [4, 6, 12, -1])
def test_any_change_is_detected(offset):
    blob = bytearray(ds.seal(sample(), KEY))
    blob[offset] ^= 1
    with pytest.raises(StoreError):
        ds.unseal(FP, KEY, bytes(blob))


def test_wrong_key_or_fingerprint():
    blob = ds.seal(sample(), KEY)
    with pytest.raises(StoreError):
        ds.unseal(FP, bytes(32), blob)
    with pytest.raises(StoreError):
        ds.unseal("ffffffff", KEY, blob)
    with pytest.raises(StoreError):
        ds.unseal(FP, KEY, blob[:20])


def test_newer_version_or_invalid_entry_refused():
    for data in ({"v": 2, "d": {}}, {"v": 1, "d": {"example.com": [["a", 0, 15, 99]]}},
                 {"v": 1, "d": {"example.com": [["a", 0, 0, 16]]}}, {"v": 1, "d": {"example.com": [[]]}},
                 {"v": 1, "d": {"example.com": [["a", "1"]]}}, {"v": 1, "d": {"example.com": [[7]]}}):
        raw = zlib.compress(json.dumps(data).encode())
        with pytest.raises(StoreError):
            DerivedStore.deserialize(FP, raw)
    with pytest.raises(StoreError):
        DerivedStore.deserialize(FP, zlib.compress(b"x" * (ds.MAX_PLAINTEXT + 1)))


def test_merge_keeps_the_higher_counter():
    local, remote = sample(), DerivedStore(FP)
    remote.put(DerivedEntry("example.com", "alice", 5))
    remote.put(DerivedEntry("example.com", "bob", 1, 0, 24))
    remote.put(DerivedEntry("new.org", "dan"))
    result = local.merge(remote)
    assert result.taken == 2 and result.changed and result.conflicts == []
    assert local.get("example.com", "alice").counter == 5
    assert local.get("example.com", "bob") == DerivedEntry("example.com", "bob", 2, 0, 12)
    assert local.get("new.org", "dan") is not None
    assert not local.merge(remote).changed


def test_remove_keeps_a_deleted_record_with_a_higher_counter():
    store = sample()
    assert store.remove("intranet:8080", "")
    assert store.get("intranet:8080", "") is None and store.for_domain("intranet:8080") == []
    assert store.record("intranet:8080", "") == DerivedEntry("intranet:8080", "", 2, deleted=True)
    assert len(store) == 3 and all(not e.deleted for e in store.entries())
    assert not store.remove("intranet:8080", "")
    assert not store.remove("example.com", "nobody")
    data = json.loads(zlib.decompress(store.serialize()))
    assert data["d"]["intranet:8080"] == [["", 2, 15, 16, 1]]
    assert DerivedStore.deserialize(FP, store.serialize()) == store


def test_deleted_flag_is_validated():
    for item in (["a", 0, 15, 16, 2], ["a", 0, 15, 16, True], ["a", 0, 15, 16, 0, 0]):
        raw = zlib.compress(json.dumps({"v": 1, "d": {"example.com": [item]}}).encode())
        with pytest.raises(StoreError):
            DerivedStore.deserialize(FP, raw)
    raw = zlib.compress(json.dumps({"v": 1, "d": {"example.com": [["a", 0, 15, 16, 0]]}}).encode())
    assert DerivedStore.deserialize(FP, raw).get("example.com", "a") == DerivedEntry("example.com", "a")


def test_deletion_wins_over_older_copies():
    local, remote = sample(), sample()
    local.remove("example.com", "alice")
    assert not local.merge(remote).changed  # the older copy does not bring alice back
    assert local.get("example.com", "alice") is None
    assert remote.merge(local).taken == 1  # and the other device learns the deletion
    assert remote == local


def test_conflict_keeps_the_larger_record_on_both_sides():
    a, b = sample(), sample()
    a.put(DerivedEntry("example.com", "alice", 1, 15, 20))  # ["alice",1,15,20]
    b.put(DerivedEntry("example.com", "alice", 1, 7))  # ["alice",1,7]
    b.remove("example.com", "carol")  # carol: counter 1, deleted
    a.put(DerivedEntry("example.com", "carol", 1, 7, 20))
    a_copy, b_copy = a.copy(), b.copy()
    result_a, result_b = a.merge(b_copy), b.merge(a_copy)
    assert a == b  # both devices make the same choice
    # the records are compared as bytes: '["alice",1,7]' > '["alice",1,15,20]' ('7' > '1'),
    # '["carol",1,7,20]' > '["carol",1,7,20,1]' (']' > ',')
    assert a.get("example.com", "alice") == DerivedEntry("example.com", "alice", 1, 7)
    assert a.get("example.com", "carol") == DerivedEntry("example.com", "carol", 1, 7, 20)
    assert len(result_a.conflicts) == len(result_b.conflicts) == 2
    for conflict in result_a.conflicts:
        assert conflict.kept.record() == max(conflict.local.record(), conflict.remote.record())
    assert [c.kept is c.local for c in result_a.conflicts] == [False, True]
    assert result_a.taken == 1 and result_b.taken == 1


def test_files(tmp_path):
    path = ds.store_path(tmp_path, FP)
    ds.save_file(path, sample(), KEY)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert ds.load_file(path, FP, KEY) == sample()
    assert [p.name for p in tmp_path.iterdir()] == [f"derived-{FP}.zenc"]
