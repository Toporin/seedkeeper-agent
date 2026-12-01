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
    assert local.merge(remote)
    assert local.get("example.com", "alice").counter == 5
    assert local.get("example.com", "bob") == DerivedEntry("example.com", "bob", 2, 0, 12)
    assert local.get("new.org", "dan") is not None
    assert not local.merge(remote)


def test_remove():
    store = sample()
    assert store.remove("intranet:8080", "")
    assert "intranet:8080" not in store.domains
    assert not store.remove("intranet:8080", "")


def test_files(tmp_path):
    path = ds.store_path(tmp_path, FP)
    ds.save_file(path, sample(), KEY)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert ds.load_file(path, FP, KEY) == sample()
    assert [p.name for p in tmp_path.iterdir()] == [f"derived-{FP}.zenc"]
