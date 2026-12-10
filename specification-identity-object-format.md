# SeedKeeper Identity Object Format (TYPE 0xC3, SUBTYPE 0x00)

Dec 7, 2026 · @Baudoin

## Overview

An identity object serves 27 HTML autocomplete attributes from 18 stored fields: 5 in the label header and 13 in the secret, with the rest derived on fill. A typical Belgian identity takes 49 bytes of secret data and 51 bytes of label, far below the \~500-byte practical limit.

Design principles:

- **No redundancy.** Store one canonical form per piece of data (e.g. `bday` as one packed date); derive the split or combined attributes when filling.
- **Frequency order.** Fields are ordered from most to least used, so trailing empty fields are simply omitted.
- **Smallest fitting encoding.** UTF-8 for free text, packed BCD for digit strings, ISO codes and enumerations for closed sets, and several fixed-size values packed into one field.
- **Header = listing, secret = filling.** The header holds what is needed to pick an identity and to fill name-and-email forms; all other personal data stays in the secret, exported only when a form is filled.
- **Forward compatible.** New fields may be appended in later revisions; older decoders ignore them.

Encoding primitives:

| Primitive | Encoding | Used for |
| --- | --- | --- |
| LV field | 1-byte length (0–255), then that many bytes; length counts encoded bytes, not characters | Every field |
| `UTF8` | UTF-8, Unicode NFC normalised, no control characters | Names, address lines, city, organisation, URL, label, email |
| `BCD` | Packed BCD, one digit per nibble, `F` filler nibble when the digit count is odd | Phone number, extension |
| `A2` | 2 ASCII letters, fixed size | Country (ISO 3166-1 alpha-2, upper case), language (ISO 639-1, lower case) |
| `ENUM` | Bit fields inside a byte | Sex, honorific prefix, name-order flags |

## Attribute selection

Of the 35 candidate attributes, 27 are served: 19 are stored directly or packed, 8 are derived, and 8 are dropped as rare or culture-specific. A dropped attribute is filled as an empty string.

| Group | Stored | Derived on fill | Dropped |
| --- | --- | --- | --- |
| Name | `given-name` (header), `family-name` (header), `honorific-prefix` (header flags), `additional-name` | `name` | `honorific-suffix`, `nickname` |
| Contact | `email` (header), `tel` (packed), `tel-extension`, `url` | `tel-country-code`, `tel-national` | `tel-area-code`, `tel-local`, `impp` |
| Address | `address-line1`, `address-line2`, `address-level2` (city), `postal-code`, `country`, `address-level1` (state/province) | `street-address`, `country-name` | `address-line3`, `address-level3`, `address-level4` |
| Organisation | `organization`, `organization-title` | — | — |
| Personal | `sex` (header flags), `bday` (packed), `language` | `bday-day`, `bday-month`, `bday-year` | — |

Rationale for the less obvious choices:

- **`name` is derived, not stored.** Two flag bits (family name first, no space separator) make the join deterministic for Western, Hungarian and CJK name orders.
- **`honorific-suffix` and `nickname` are dropped.** Forms almost never ask for them.
- **`tel-area-code` and `tel-local` are dropped.** They only make sense for North American numbering and are rare even there.
- **`impp` is dropped.** Instant-messaging handles are practically never requested by web forms.
- **`address-line3`, `address-level3` and `address-level4` are dropped.** They cover districts and sub-localities that few forms use; users who need them can put that text in `address-line2`.
- **`country-name` is derived from the ISO code.** This also lets the filler give the country name in the form's language ("Belgique", "België", "Belgium").
- **`postal-code` stays UTF-8.** UK, Dutch and Canadian codes contain letters, and two encodings would complicate the format for a 2-byte saving.

## Label header format

The label holds five LV fields (profile label, email, given name, family name, flags) and must not exceed 127 bytes including the five length bytes. TYPE = `0xC3` (SECRET\_TYPE\_IDENTITY) and SUBTYPE = `0x00` go in the fixed metadata of the header, as for other object types.

| # | Field | Encoding | Example |
| --- | --- | --- | --- |
| 0 | Profile label (user-chosen, e.g. "Personal", "Work") | `UTF8`, required | `Personal` |
| 1 | `email` | `UTF8`, optional | `jp.dupont@example.be` |
| 2 | `given-name` | `UTF8`, optional | `Jean-Pierre` |
| 3 | `family-name` | `UTF8`, optional | `Dupont` |
| 4 | Flags (sex, honorific, name order) | 1 byte, optional; omitted when `0x00` | `05` |

Email, name and flags go in the header for two reasons. The selection list can show "Personal · Jean-Pierre Dupont", which tells profiles apart better than a label alone. And title, name and email together are the most common sign-up and newsletter combination, so those forms can be filled without exporting the secret.

Flags byte (field 4):

| Bits | Meaning | Values |
| --- | --- | --- |
| 0–1 | `sex` | 0 = not set, 1 = M, 2 = F, 3 = X |
| 2–4 | `honorific-prefix` | 0 = none, 1 = Mr, 2 = Mrs, 3 = Ms, 4 = Miss, 5 = Mx, 6 = Dr, 7 = Prof |
| 5 | Name order | 0 = given name first, 1 = family name first |
| 6 | Name separator | 0 = space, 1 = no separator (e.g. Chinese, Japanese) |
| 7 | Reserved | 0; decoders ignore it |

The honorific is stored language-neutral: the filler maps it to the form's own option labels (`Mr` → "M.", "Dhr.", "Herr"…), matching case-insensitively.

With the name-order bits next to the names, the full `name` attribute can be derived exactly from the header. Only `additional-name` is in the secret: before the secret is exported, `name` is built without the middle name. The birthday stays in the secret because name, email and birthday together are what many services use to verify identity.

Size rule: the sum of the five fields, each counted as 1 length byte plus its UTF-8 bytes, is at most 127 bytes; an empty flags field adds nothing. An encoder rejects an identity that exceeds this and asks the user to shorten the profile label; fields never move between header and secret. Realistic identities use 37–98 bytes:

| Case | Label | Email | Given | Family | Flags | Total (bytes) |
| --- | --- | --- | --- | --- | --- | --- |
| Long Cyrillic (Константинова, 2 bytes per letter) | 12 | 34 | 20 | 26 | 1 | 98 |
| Long Portuguese (Maria da Conceição Rodrigues Ferreira da Silva) | 8 | 36 | 20 | 27 | 1 | 97 |
| Long Belgian (jean-pierre.vandenbossche@company-name.be) | 13 | 41 | 11 | 15 | 1 | 86 |
| Typical (Jean-Pierre Dupont) | 8 | 20 | 11 | 6 | 1 | 51 |
| Chinese (王伟, 3 bytes per character) | 6 | 19 | 3 | 3 | 1 | 37 |

## Secret data format

The secret is a sequence of up to 13 LV fields in the fixed order below, most used first. An empty field is written as length `0x00`; empty fields at the end are omitted.

| # | Field | Encoding | Max bytes | Example value | Example bytes |
| --- | --- | --- | --- | --- | --- |
| 0 | `tel` | Packed phone (below) | 8 | +32 470 12 34 56 | `06 23 24 70 12 34 56` |
| 1 | `address-line1` | `UTF8` | 255 | Rue de la Loi 16 | `10 52 75 … 36` |
| 2 | `postal-code` | `UTF8` | 255 | 1000 | `04 31 30 30 30` |
| 3 | `address-level2` (city) | `UTF8` | 255 | Bruxelles | `09 42 72 … 73` |
| 4 | `country` | `A2`, upper case | 2 | BE | `02 42 45` |
| 5 | Birthday and language | Packed (below) | 6 | 1985-03-14, fr | `06 19 85 03 14 66 72` |
| 6 | `address-line2` | `UTF8` | 255 |  |  |
| 7 | `additional-name` | `UTF8` | 255 |  |  |
| 8 | `organization` | `UTF8` | 255 |  |  |
| 9 | `organization-title` | `UTF8` | 255 |  |  |
| 10 | `address-level1` (state/province) | `UTF8` | 255 |  |  |
| 11 | `url` | `UTF8` | 255 |  |  |
| 12 | `tel-extension` | `BCD` | 8 |  |  |

### Packed phone (field 0)

The phone number is stored as one BCD digit string: one digit giving the length of the country calling code (1–3), then the country code, then the national significant number without trunk prefix (no leading `0`). E.164 limits the number to 15 digits, so the field is at most 16 digits = 8 bytes.

```
+32 470 12 34 56  ->  "2" + "32" + "470123456"  ->  "232470123456"  ->  23 24 70 12 34 56
+1 617 555 1234   ->  "1" + "1"  + "6175551234" ->  "116175551234"  ->  11 61 75 55 12 34
```

Storing the country code length avoids needing a table of calling codes to split the number back.

### Birthday and language (field 5)

Field 5 packs the birthday and the language into 0, 4 or 6 bytes. It may be truncated after the birthday, in the same spirit as trailing-field omission.

| Offset | Size | Content |
| --- | --- | --- |
| 0 | 4 | `bday` as BCD `YYYYMMDD`; `0000` = year unknown, `00` = month or day unknown |
| 4 | 2 | `language` as `A2`, ISO 639-1 lower case (e.g. `fr`, `nl`) |

If a language is stored without a birthday, the birthday bytes are `00 00 00 00`. If neither is known, the field is empty.

## Derivation rules

Every served attribute comes from the stored fields by one fixed rule; an attribute whose source is empty is filled as an empty string.

| Attribute | Rule | Example |
| --- | --- | --- |
| `name` | Non-empty parts joined by the separator (space, or none if flags bit 6): given, additional, family; or family, given, additional if flags bit 5. Without the secret, `additional-name` is left out | Jean-Pierre Dupont |
| `given-name`, `family-name` | Header fields 2, 3 | Jean-Pierre |
| `additional-name` | Secret field 7 |  |
| `honorific-prefix` | Header flags bits 2–4, mapped to the form's option labels | Mr → "M." |
| `email` | Header field 1 | jp.dupont@example.be |
| `tel` | `+` + country code + national number | +32470123456 |
| `tel-country-code` | `+` + country code | +32 |
| `tel-national` | National significant number; the filler may add the country's trunk prefix (`0` in BE, FR, NL, DE, UK) | 470123456 |
| `tel-extension` | Secret field 12 |  |
| `url` | Secret field 11 |  |
| `street-address` | `address-line1`, then a newline and `address-line2` if not empty | Rue de la Loi 16 |
| `address-line1`, `address-line2` | Secret fields 1, 6 | Rue de la Loi 16 |
| `address-level1`, `address-level2` | Secret fields 10, 3 | Bruxelles |
| `postal-code` | Secret field 2 | 1000 |
| `country` | Secret field 4 | BE |
| `country-name` | Country name for secret field 4 in the form's language (CLDR) | Belgique |
| `organization`, `organization-title` | Secret fields 8, 9 |  |
| `bday` | `YYYY-MM-DD` from secret field 5, only when year, month and day are all known | 1985-03-14 |
| `bday-year`, `bday-month`, `bday-day` | Each component when non-zero, as a decimal number | 1985, 3, 14 |
| `sex` | Header flags bits 0–1 as `M`, `F` or `X` | M |
| `language` | Secret field 5, bytes 4–5 | fr |
| `address-line3`, `address-level3`, `address-level4`, `honorific-suffix`, `nickname`, `tel-area-code`, `tel-local`, `impp` | Not supported: empty |  |

When filling, the filler adapts format to the target field: leading zeros for 2-digit month or day selects, 2-digit years when `maxlength` is 2, and option matching for `<select>` elements (honorific, country, sex, month).

## Encoding and decoding rules

Encoders must produce the shortest valid form; decoders must accept any valid form and ignore what they do not know.

Encoder rules:

1. Normalise every `UTF8` string to Unicode NFC and reject control characters (U+0000–U+001F, U+007F–U+009F).
2. Reject any field longer than 255 bytes, a label header over 127 bytes (5 fields included), or an empty profile label.
3. Write each empty field in the middle as a single `0x00` length byte; drop all trailing empty fields.
4. Phone: country code 1–3 digits, total at most 15 digits, digits only. Strip spaces, dashes, the leading `+` and any trunk prefix before encoding.
5. Country: 2 ASCII letters, stored upper case. Language: 2 ASCII letters, stored lower case.
6. Flags: write the header flags field only when the byte is not `0x00`; it is the last header field, so it is then simply omitted.
7. Birthday and language: write 4 bytes with a birthday, 6 bytes with a language; write `00 00 00 00` as the birthday when only the language is known. Leave the field empty when neither is known.
8. Month must be 0–12 and day 0–31; year 0 means unknown.

Decoder rules:

1. Read LV fields until the data ends; a length that runs past the end of the data is an error.
2. Treat missing trailing fields as empty strings; a missing flags field means `0x00`.
3. Ignore header fields after index 4, secret fields after index 12 and the reserved flag bit 7, so later revisions can extend the format without a new SUBTYPE.
4. In BCD, strip one trailing `F` nibble; any other nibble above 9 is an error.
5. Accept a birthday and language field of 0, 4 or 6 bytes; ignore bytes beyond offset 5.

`Versioning`: appending fields or using reserved bits keeps SUBTYPE `0x00`. Changing the meaning or order of an existing field requires a new SUBTYPE.

## Worked example

A Belgian personal identity encodes to a 51-byte label and a 49-byte secret; secret fields 6–12 are empty and omitted. The bytes below were produced and round-tripped by the reference implementation.

Input: label "Personal", email jp.dupont@example.be, Mr Jean-Pierre Dupont (M), +32 470 12 34 56, Rue de la Loi 16, 1000 Bruxelles, BE, born 1985-03-14, language fr.

```
LABEL (51 bytes)
08 50 65 72 73 6f 6e 61 6c                          [0]  label       "Personal"
14 6a 70 2e 64 75 70 6f 6e 74 40 65 78 61 6d
   70 6c 65 2e 62 65                                 [1]  email       "jp.dupont@example.be"
0b 4a 65 61 6e 2d 50 69 65 72 72 65                 [2]  given-name  "Jean-Pierre"
06 44 75 70 6f 6e 74                                [3]  family-name "Dupont"
01 05                                               [4]  flags 0x05 (sex M, Mr)

SECRET (49 bytes)
06 23 24 70 12 34 56                                [0]  tel         cc len 2, "32", "470123456"
10 52 75 65 20 64 65 20 6c 61 20 4c 6f 69 20 31 36  [1]  address-line1 "Rue de la Loi 16"
04 31 30 30 30                                      [2]  postal-code "1000"
09 42 72 75 78 65 6c 6c 65 73                       [3]  city        "Bruxelles"
02 42 45                                            [4]  country     "BE"
06 19 85 03 14 66 72                                [5]  bday 1985-03-14, language "fr"
```

Flags `0x05` = sex 1 (M) in bits 0–1 + honorific 1 (Mr) shifted to bits 2–4 (`0x04`). Adding a work organisation and title would append secret fields 6–9, with `00` bytes for the empty `address-line2` and `additional-name`.
