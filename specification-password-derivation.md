# Specification: passwords derived from a master password

Status: implemented in seedkeeper-agent (`derivation.py`, `derived_store.py`, `derived_index.py`,
`nostr_sync.py`, `session.py`) and seedkeeper-browser (`content/pwgen.js`, `background/keepass.js`).
Format versions: salt `pwgen-v1`, store JSON `v: 1`, file `ZENC\x01`, Nostr slot key `nostr-blob/v1` with NIP-44 v2.

## 1. Overview

A site password can be kept in two ways:

| | Standard password | Derived password |
| --- | --- | --- |
| On the card | Password secret (type `0x90`, subtype `0x01`): password, login and site | nothing per site: one master password (type `0x91`) for all |
| Off the card | nothing | domain, login, counter, type, length, in an encrypted file |
| Card memory | one secret per login | none |
| Password chosen by | the user or the generator | the card: HMAC-SHA512 of the master password |

A derived password is recomputed by the card each time it is filled:

```
password = render( HMAC-SHA512(key = salt(domain, login, counter), message = master_password), type, length )
```

The same master password, domain, login, counter, type and length always give the same password, so the
parameters are enough to recover it, and the parameters alone reveal nothing about the password.

## 2. Master passwords

- Secret type `0x91` (`SECRET_TYPE_MASTER_PASSWORD`). Secret data `[size(1) | master_password]`.
- Identified by its **fingerprint**: the 4 bytes (8 hex characters) of the secret header, i.e.
  `SHA-256([size | master_password])[:4]`. Every off-card data (file name, store header, Nostr key) refers to the
  fingerprint, never to the secret ID, so a backup card holding the same master password uses the same data.
- Several master passwords are supported. At unlock the agent lists the `0x91` secrets of the card and uses each
  one that has a store file (section 6); entries of all of them are listed and filled.
- New derived passwords use the **dedicated** master password: the `0x91` secret labelled
  `Seedkeeper-agent-master-password` (lowest secret ID if several). If there is none, the agent creates it the first
  time the user chooses a derived password, with `seedkeeper_generate_random_secret`:

  | Argument | Value |
  | --- | --- |
  | stype | `0x91` |
  | subtype | `0x00` |
  | size | 64 |
  | export_rights | **`0x01`** (`SECRET_EXPORT_ALLOWED`) — see below |
  | label | `Seedkeeper-agent-master-password` |
  | save_entropy | `0x00` |
  | entropy | 64 bytes from `os.urandom` |

  The card stores `SHA-512(entropy | card randomness)`.

**Export rights.** The applet (`deriveMasterPassword`, INS `0xAF`) refuses derivation with status `0x9C31` unless
`export_rights & 0x03 == 0x01`. A master password created with `SECRET_EXPORT_SECUREONLY` (`0x02`) can therefore
not be derived at all, so the agent creates it with `0x01`. The consequence: with the PIN, the master password
itself can be exported in plaintext (`seedkeeper_export_secret`), as can every standard Password secret the agent
stores. If the applet later accepts derivation from secure-only secrets, `EXPORT_ALLOWED` in
`Session._dedicated_master()` is the only value to change. A dedicated master password that cannot be derived is
reported to the user; the agent does not create a second one.

## 3. Derivation on the card

pysatochip `seedkeeper_derive_master_password(salt, sid)` sends APDU `B0 AF 01 00 | sid(2) | salt_size(1) | salt`.
The card computes `HMAC-SHA512(key = salt, message = master_password)` (applet `HmacSha512.computeHmacSha512`;
the key is limited to 128 bytes, the message to 64) and returns `[size(2) | 64 bytes | sig_size(2) | sig]`, signed
with the authentikey. pysatochip verifies that signature and raises if it does not match. Each derivation
increments the secret's export counter (one byte, wraps around).

The agent uses the first bytes of the result in three ways, with salts that cannot collide:

| Use | Salt | Bytes used |
| --- | --- | --- |
| A site password | `pwgen-v1` ‖ … (80 bytes, section 4) | all 64 |
| Store encryption key (AES-256-GCM) | `data-store-v1` (13 bytes) | first 32 |
| Sync secret (HKDF input of the Nostr key, section 7.1) | `data-sync-v1` (12 bytes) | first 32 |

## 4. Salt

```
salt = "pwgen-v1" (8 bytes, ASCII)
     ‖ SHA-256(UTF-8(domain))  (32 bytes)
     ‖ SHA-256(UTF-8(login))   (32 bytes)
     ‖ counter                 (8 bytes, unsigned, big endian)
```

80 bytes in total (the card accepts up to 128).

- **domain**: the compact domain of the page, as the agent stores it for standard passwords
  (`matching.compact_domain`): host in lowercase Punycode, without a leading `www.`, plus `:port` if it is not the
  scheme's default one. `https://www.Example.com/login` → `example.com`; `http://intranet:8080/` → `intranet:8080`.
- **login**: the username as typed, without normalization (may be empty).
- **counter**: 0 to 2⁶⁴−1, 0 by default. Increase it to get a new password for the same site and login.

The stored domain and login are used as they are when the password is recomputed, so the normalization above only
matters when a password is first generated.

## 5. Parameters and rendering

### 5.1 Type and length

`type` is an integer 0–15:

- `0`: BIP39 mnemonic. `length` is the number of words: 12 (default), 18 or 24.
- `1`–`15`: password string. `type` is a mask of the character sets; at least one bit is set. Default 15.
  `length` is 4–64 characters, default 16.

| Bit | Value | Set |
| --- | --- | --- |
| 0 | 1 | lowercase `abcdefghijklmnopqrstuvwxyz` |
| 1 | 2 | uppercase `ABCDEFGHIJKLMNOPQRSTUVWXYZ` |
| 2 | 4 | digits `0123456789` |
| 3 | 8 | symbols `` !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~ `` (Python `string.punctuation`) |

Type and length are not part of the salt: changing only them reuses the same 64 bytes.

### 5.2 Password string (LessPass rendering)

```python
def render_password(derived: bytes, mask: int, length: int) -> str:
    sets = [chars for bit, chars in CHARSETS if mask & bit]      # in the order of the table above
    charset = "".join(sets)
    entropy = int.from_bytes(derived, "big")                      # 512-bit integer
    password = ""
    for _ in range(length - len(sets)):                           # most of the password
        entropy, r = divmod(entropy, len(charset))
        password += charset[r]
    extra = ""
    for chars in sets:                                            # one character of each enabled set
        entropy, r = divmod(entropy, len(chars))
        extra += chars[r]
    for char in extra:                                            # inserted at positions drawn from the entropy
        if password:
            entropy, r = divmod(entropy, len(password))
        else:
            r = 0
        password = password[:r] + char + password[r:]
    return password
```

This is LessPass's `renderPassword` (https://docs.rs/crate/lesspass/latest/source/src/lib.rs) applied to the
card's 64 bytes: with LessPass's own entropy (PBKDF2) it gives LessPass's passwords, e.g. `WHLpUL)e00[iHR+w` for
its reference vector. One deviation: LessPass divides by `len(password)`, which is 0 when the length equals the
number of enabled sets (e.g. 4 characters, 4 sets); the first character is then put at position 0. Every enabled
set appears at least once.

### 5.3 BIP39 mnemonic

The first 16, 24 or 32 bytes (12, 18, 24 words) of the 64 bytes are the BIP39 entropy, converted with the standard
English word list (python-mnemonic `Mnemonic("english").to_mnemonic`). Words are separated by single spaces.

### 5.4 Test vectors

Master password: the 64 bytes `00 01 02 … 3f` (fingerprint `94e6b209`). Domain `example.com`, login
`alice@example.com`, counter 0:

```
salt    707767656e2d7631 a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947
        ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976 0000000000000000
derived 9b55f300211532c2048fd0a32d567d2687179a2ae8621914005b4f2dbf3e0f9a
        f12506cbbea4da6e4c21ccf6a7fb4b96148ad51b95320467bbfb3f33aa9337e8
```

| type | length | password |
| --- | --- | --- |
| 15 | 16 | `e}Fup_-g;_p8O>1-` |
| 7 | 20 | `Sw4Gh0xvNdyROUz0LIT3` |
| 4 | 6 | `006285` |
| 15 | 4 | `0]Bo` |
| 0 | 12 | `opera question scale drama farm genre banana wheel permit height palm estate` |

Counter 1, type 15, length 16: `uE'Dxdy[S21w9#dt`.
Store key (`data-store-v1`): `55034838a8055f1cdbda0306aa7fce1a51e2e1501f39623e6c67d10fc25ec78b`.
Sync secret (`data-sync-v1`): `7f4cd433c0451abf87f317819a19f4af3321c204f942e259b33ed2f32678d2da`; Nostr private
key (`slot_key`, section 7.1): `1cafe9baa1a09e564834e73f191679407af66b6cff6f1599c9216d72f30f58b1`; public key
`b64c40ac8fb46c95928ebbf9071b03977f49f972f7120843b33f9c51202cc6eb`.

## 6. Storage

### 6.1 In memory

Per master password fingerprint, a `DerivedStore`: `{domain: {login: DerivedEntry(domain, login, counter, type,
length, deleted)}}`. A page is looked up by its candidate keys (its host and each parent domain, with and without the
port), then every candidate entry goes through the same matching rules as standard passwords
(`matching.match_entry`: subdomains of the entry's domain match, never the reverse; port must match; `http:` pages
are manual only). Several logins per domain are supported, each with its own counter, type and length. Deleted
entries (section 6.2) are kept in the store but never listed, matched or filled. The stores and the keys derived
from the card are dropped when the card is locked.

### 6.2 Serialization

zlib (level 9) of compact UTF-8 JSON (no spaces, domains and logins sorted):

```json
{"v":1,"d":{"example.com":[["alice@example.com"],["bob",2,0],["carol",3,15,16,1]]}}
```

Each entry is `[login, counter, type, length, deleted]`, and trailing values equal to their default (counter 0,
type 15, length 16 or 12 words when type is 0, deleted 0) are left out. Above: alice uses counter 0 and a
16-character password with all sets; bob a 12-word BIP39 mnemonic with counter 2; carol was deleted. A reader
rejects the whole store if `v` is not 1 or any entry is invalid (section 5.1; `deleted` must be the number 0 or 1);
a store is never partially loaded.

- **Deleted entries.** `deleted` = 1 marks an entry that was deleted (replaced by a card entry, or by a derived
  entry with another login). The record is kept, so that merging with an older copy (section 7.4) does not bring
  the entry back. Its type and length are those it had; they are not used.
- **The counter goes up on every change.** A new password for a login, a change of type or length, and a deletion
  each give the record a counter higher than the one stored, deleted or not: the generator proposes the next
  counter, refuses a counter that is not higher (unless the parameters are exactly the stored ones, which gives the
  same password), and a deletion adds 1. So a record with a higher counter is always the more recent one.

### 6.3 File format

```
"ZENC\x01" (5 bytes: magic and version) ‖ fingerprint (4 bytes) ‖ nonce (12 bytes) ‖ AES-256-GCM(ciphertext ‖ tag 16 bytes)
```

- Key: the first 32 bytes of the card's derivation with the salt `data-store-v1`.
- Associated data: the 9-byte header (magic, version and fingerprint): not encrypted, but authenticated, so the
  version or the fingerprint cannot be changed without decryption failing.
- A fresh random nonce on every write.
- Plaintext: the zlib-compressed JSON of section 6.2.
- File: `<config dir>/derived-<fingerprint>.zenc`, one per master password, mode 0600, written atomically
  (temporary file, fsync, rename, fsync of the directory).
- A file that cannot be decrypted or parsed is reported at unlock and is **never overwritten**: derived passwords
  of that master password are unavailable until it is fixed (or removed, which loses its parameters).

Differences from the suggested code: its `decrypt` started the ciphertext 4 bytes too early (it skipped the
fingerprint in the header but not in the ciphertext offset), so every decryption would have failed; and it passed
only the magic as associated data, which left the fingerprint unauthenticated.

## 7. Synchronization over Nostr

Started by the user from the tray menu (**Sync login databases...**); automatic sync is off by default
(`"nostr_sync": false` in `config.json`). Needs the optional dependencies coincurve and websockets
(`pip install '.[sync]'`). Relays: `nostr_relays`, by default `relay.damus.io`, `nos.lol`, `relay.snort.social`,
`nostr.mom`, `relay.nostr.net`.

### 7.1 Key

```
sync_secret = first 32 bytes of the card's derivation with the salt "data-sync-v1"
sk          = HKDF-SHA256(IKM = sync_secret, salt = "nostr-blob/v1", info = "slot:default:<ctr>", L = 32)
```

with `ctr` = 0, 1, … until `sk` is a valid secp256k1 private key (0 < sk < n; any other value has a probability
of about 2⁻¹²⁸). One Nostr identity per master password. The public key is the x-only secp256k1 key of `sk`. Other
slot names would give other, unlinkable identities (section 7.5).

### 7.2 Event

Kind `30078` (NIP-78), tags `[["d", ""]]` (the empty d tag, the protocol default, so nothing names the
application), signed with BIP-340 Schnorr (NIP-01). Kind 30078 is addressable: relays keep the newest event per
(pubkey, kind, d tag), so one event replaces the previous version as a whole.

### 7.3 Content: two layers of encryption

```
content = NIP-44 v2 payload, encrypted from sk to its own public key, of the raw bytes of the store file (section 6.3)
```

- Inside: the store file, AES-256-GCM with the store key (`data-store-v1`). Its header (`ZENC\x01` and the master
  password fingerprint) is only authenticated, not encrypted.
- Outside: NIP-44 v2 (https://github.com/nostr-protocol/nips/blob/master/44.md): conversation key =
  HKDF-extract(salt `nip44-v2`, ECDH x-coordinate of `sk` and its own public key); per message a random 32-byte
  nonce, HKDF-expand to a ChaCha20 key, ChaCha20 nonce and HMAC key; plaintext padded (2-byte length, then zeros up
  to `calc_padded_len`); HMAC-SHA256 over nonce ‖ ciphertext; payload `base64(0x02 ‖ nonce ‖ ciphertext ‖ mac)`.
  Relays therefore see neither the header nor the fingerprint, and only a padded size.
- NIP-44 is applied to the file's **raw bytes**, not to a base64 text of it. The payload has exactly the standard
  NIP-44 v2 format, so observers cannot tell it apart from any other NIP-44 content. Only the decrypted plaintext is
  binary instead of UTF-8 text, so a generic NIP-44 library needs its byte-level functions to read it (any reader
  needs this code and the card anyway). This avoids a 33% inner base64 overhead.
- The implementation passes the official NIP-44 test vectors (`tests/nip44.vectors.json`, SHA-256
  `269ed0f6…3ce25040` as published in NIP-44). The June 2026 revision of NIP-44 also allows plaintexts of
  65,536 bytes or more, with a 6-byte length prefix; these are decrypted but never produced.

### 7.4 Read, write, merge

- Read: query every relay for `{"authors": [pubkey], "kinds": [30078], "limit": 5}` (no `#d` filter: the key is
  dedicated, and some relays handle an empty `#d` filter badly). Keep events whose id and signature are valid,
  with kind 30078 and a d value of `""` (no d tag counts as `""`). Take the newest (`created_at`, then the lowest id,
  as relays do); if it cannot be decrypted, try the next one.
- Write: one event with `created_at = max(now, newest remote created_at + 1)`, sent to every relay; success if at
  least one accepts it.
- Size: at most `MAX_SYNC_BLOB` = 40,960 bytes of store file. strfry, which many relays run, refuses events over
  65,536 bytes of JSON by default. A 40,960-byte plaintext gives an event of about 55 KB; the next padding size
  (49,152) would not fit. A larger store is not published and the agent reports it. That is several thousand
  logins: about 9 bytes each once compressed, measured on generated domains and logins.

When it runs:
- **Manually**, from the tray menu item **Sync login databases...**. Its window explains what will be sent (the
  encrypted database, with only the domains and logins and the parameters needed to derive each password; never a
  password, not even encrypted) and lists the relays. **Cancel** is the default button; **Sync** starts the
  synchronization of the store of each master password in use on the card (section 8, Unlock), with its progress
  shown in the window, then a summary per master password and any conflicts. The card must be inserted and
  unlocked: otherwise the window says so (and opens the PIN window if the card is locked), and Sync can be clicked
  again.
- **Automatically**, only with `"nostr_sync": true`: after unlock for each master password in use, and after each
  change of a store, in a background thread. The outcome, conflicts included, is only logged.

One sync is: fetch; if a remote copy exists, decrypt it and **merge** it into the local store; save the local file
if it changed; publish the local store unless the relays already have exactly it.

Merge rule, per (domain, login), deleted records included:
- present on one side only: kept;
- different counters: the higher counter wins (section 6.2: every change raises it);
- equal counters and different records: a **conflict** (the login was changed on two devices before they synced).
  The larger serialized record wins: the compact JSON of each entry (`[login, counter, type, length, deleted]`
  without the trailing defaults, as in section 6.2), compared as UTF-8 bytes. For example `["bob",1,7]` wins over
  `["bob",1,15,20]` (`7` > `1`), and `["bob",1]` over `["bob",1,15,16,1]` (`]` > `,`). Every device makes the same
  choice, so all copies converge.

The sync window lists each conflict (domain, login, the version kept and the one dropped) and advises to reset the
password on the site and generate a new one if the site refuses it. Nothing about conflicts is stored. A remote copy
that cannot be read (for example written by a newer version) is never overwritten.

### 7.5 Privacy

Relays and anyone reading them see: one public key per master password (not linkable to the card or to the
fingerprint), the padded size of the store (size classes of 32 bytes below 256, then one eighth of the next power
of two), the time of each update, the agent's IP address, and the relays it uses. They cannot read the content,
learn the fingerprint, or forge an update. The event looks like the encrypted private settings that many Nostr
apps store under kind 30078.

Possible extension for stores above the size limit: split the entries over several events by a hash of the domain,
each part under its own slot key (`slot:part-<i>:<ctr>`). Because merging is per entry, each part stays
self-contained.

### 7.6 Reviewing what is published

After each sync the agent gives NIP-19 identifiers of the event, so the user can fetch it with any Nostr tool and
check what the relays hold (an opaque NIP-44 payload, the tags, the time and the size):

- **naddr** (`naddr1…`): kind 30078, the public key, the empty d tag (a TLV of length 0) and up to 3 relay hints.
  It names the address, so it always resolves to the newest version. Shown in the sync window for each master
  password, with a link to a web viewer (`https://njump.me/<naddr>`), and logged.
- **nevent** (`nevent1…`) and the **event id** (hex): this version only; relays drop it once a newer version
  replaces it. Logged, for an audit trail of each update.

The relay hints are the relays that accepted the published event, or that returned the fetched one when nothing
was published. Anyone holding the naddr (or the public key) can link the updates of this database to each other,
as the relays can; the window warns that opening the link gives the viewer site the user's IP address and this
address. For example, with the `nak` command line tool: `nak fetch naddr1…`.

## 8. Agent behaviour

### Unlock
List headers, index standard passwords, then for each `0x91` secret with a store file: derive the store key,
open the file. With automatic sync on, also the dedicated master password, and derive the sync keys. Failures are
reported but do not prevent the unlock. The master passwords **in use** are those with a store file, plus the
dedicated one.

### `generate-password`
With a `url` (and the card unlocked and the browser associated), the agent opens its generator window:
random or derived; for derived, the login (pre-filled from the page), counter, type and length. If the dedicated
store already has an entry for this domain and login, the counter proposed is the next one and the type and length
are the saved ones; after a deleted entry, the counter proposed is also the next one. A counter that is not higher
than the stored one is refused unless all parameters are those stored (section 6.2). Choosing derived creates the dedicated master password if needed, opens its store, derives the
password (rate-limited like an export) and remembers it as **pending** (SHA-256 of the password, parameters) for 30
minutes, in memory.

For a **random** password (stored on the card if saved), the same window offers type, character sets and length
(or words), and shows the password, hidden by default, with a button to show it and a **Generate** button; the user
may edit it. It is made of 64 bytes from the operating system's CSPRNG, rendered as in section 5.2 (or 5.3 for a
BIP39 mnemonic): the same rendering as a derived password, from random bytes instead of the card's derivation. The
proposed length is the setting `password_generator_length` (16), kept within 4–64. The reply is the password as
shown when the user clicks OK. A strength meter rates it: poor below 40 bits, weak below 75, good below 100, else
excellent. An unchanged generated password is rated by the entropy of its generation (a BIP39 mnemonic of n words:
32n/3 bits; a password of length L with n sets: (L − n)·log₂(size of the joined sets) + Σ log₂(size of each set),
ignoring the random positions). An edited one is rated by zxcvbn, which underestimates random strings. Without a
`url`, or with the card locked, the reply is a random password made by the agent without asking.

### `set-login`
If the submitted password is a pending derived password for the same domain and login, the save window asks how
to keep it: **derived** (only the parameters, in the store file: no card memory used) or **standard** (a Password
secret on the card). Any other password is saved on the card as before. Updating an entry (`uuid` given)
replaces it whichever way the old and new ones are stored: card secret deleted, or derived entry marked deleted
(section 6.2).

### `get-logins`
Standard and derived entries together. A derived entry has `uuid` `d-<fingerprint>-<16 hex>` (the first 16 hex
characters of `SHA-256(domain "\n" login)`), stable across counters, and name `<site> (derived)`.

### `get-credential`
For a derived `uuid`: same matching, manual-only warning, approval (`approval_mode`, remembered per entry id and
host) and rate limit as a card export; then the card derives the password. The login returned is the stored one.

## 9. Protocol changes

`generate-password` request message (encrypted), new optional fields:

```json
{ "action": "generate-password", "requestID": "…", "url": "https://example.com/join",
  "login": "alice@example.com", "keys": [ { "id": "…", "key": "…" } ] }
```

When `url` is present and the card is unlocked, `keys` must hold a valid association. The reply is unchanged
(`password`). `get-credential` and `set-login` accept a derived entry id as `uuid`.

The extension sends `url` = the tab's URL (never one supplied by the content script), and only when the request
comes from the top frame or a frame of the same origin (or one allowed in Site Preferences); other frames get a
random password. `login` is the value of the username field paired with the password field, if any.

## 10. Security notes

- The generator window can reproduce a saved derived password (same domain, login and counter): that requires the
  user's explicit choice in the agent's window, which shows the requesting browser and the domain.
- The card never checks which master password it derives from against the fingerprint at fill time; the agent
  uses the secret ID read from the headers at unlock. If another program replaced that secret meanwhile, the
  password would simply be wrong.
- The store is compressed before encryption; its size reveals roughly how many entries it holds.
- With export rights `0x01` (section 2), the PIN alone is enough to export the master password from the card.
