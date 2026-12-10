# SeedKeeper Credit Card Object Format (TYPE 0xC2, SUBTYPE 0x00)

## Overview

A credit card object stores a payment card in a SeedKeeper secret, so that the Seedkeeper-Browser extension can fill
the 10 HTML autocomplete `cc-*` attributes of a checkout form. It holds 10 fields: 4 in the label header and 6 in the
secret. A typical card takes 26 bytes of label and 26 bytes of secret data.

Design principles:

- **Header = listing, secret = filling.** The header holds only what is needed to pick a card in a list
  ("JOHN A DOE - 4111 **** **** 1111"): a description, the cardholder name and the first and last digits. The full
  number, expiry date and security code stay in the secret, exported only when the user fills a form with this card.
- **Smallest fitting encoding.** UTF-8 for text, packed BCD for digit strings.
- **Trailing fields may be omitted.** Fields are ordered from most to least used, and empty fields at the end are
  left out.

Encoding primitives:

| Primitive | Encoding | Used for |
| --- | --- | --- |
| LV field | 1-byte length (0–255), then that many bytes; the length counts encoded bytes, not characters or digits | Every field |
| `UTF8` | UTF-8 encoding of the string | Descriptor, cardholder names |
| `BCD` | Packed BCD, one digit per nibble, `F` filler nibble when the digit count is odd | Card number, first and last digits, expiry date, security code |

## Label header format

The label holds four LV fields and must not exceed 127 bytes, including the four length bytes. TYPE = `0xC2`
(`SECRET_TYPE_CREDIT_CARD`) and SUBTYPE = `0x00` go in the fixed metadata of the header, as for other object types.

```
[ descriptor_size(1b) | descriptor | cc_name_size(1b) | cc_name |
  cc_first_digits_size(1b) | cc_first_digits | cc_last_digits_size(1b) | cc_last_digits ]
```

| # | Field | Encoding | Example |
| --- | --- | --- | --- |
| 0 | `descriptor`: short description chosen by the user | `UTF8`, optional | `Personal` |
| 1 | `cc_name`: cardholder name, as embossed on the card | `UTF8`, optional | `JOHN A DOE` |
| 2 | `cc_first_digits`: first digits of the card number, usually 4 | `BCD`, optional | `4111` |
| 3 | `cc_last_digits`: last digits of the card number, usually 4 | `BCD`, optional | `1111` |

The first and last digits let the card be shown as `4111 **** **** 1111` without exporting the secret; the first
digits also identify the card brand (Visa, Mastercard, American Express…). They duplicate part of `cc_number` and
must be consistent with it.

## Secret data format

The secret is a sequence of six LV fields in the fixed order below.

```
[ cc_number_size(1b) | cc_number | cc_exp_size(1b) | cc_exp | cc_csc_size(1b) | cc_csc |
  cc_given_name_size(1b) | cc_given_name | cc_additional_name_size(1b) | cc_additional_name |
  cc_family_name_size(1b) | cc_family_name ]
```

| # | Field | Encoding | Example value | Example bytes |
| --- | --- | --- | --- | --- |
| 0 | `cc_number`: full card number, digits only | `BCD` | 4111111111111111 | `08 41 11 11 11 11 11 11 11` |
| 1 | `cc_exp`: expiry date as `MMYY` | `BCD`, 4 digits | 0328 (March 2028) | `02 03 28` |
| 2 | `cc_csc`: card security code (CVC, CVV), 3 or 4 digits | `BCD` | 123 | `02 12 3f` |
| 3 | `cc_given_name` | `UTF8` | John | `04 4a 6f 68 6e` |
| 4 | `cc_additional_name` (middle name) | `UTF8` | A | `01 41` |
| 5 | `cc_family_name` | `UTF8` | Doe | `03 44 6f 65` |

The split names are optional: they are only needed for forms with separate `cc-given-name` / `cc-family-name`
fields, and when the embossed name cannot be split reliably. Without them, the filler splits `cc_name` (below).

## Packed BCD digits

Each digit takes one nibble, so two digits fit in a byte. When the number of digits is odd, an `F` nibble is added at
the end; `F` is never a decimal digit, so the decoder knows it is padding and strips it. Leading zeros are kept.

```python
def encode_digits(s: str) -> bytes:
    if s and not (s.isascii() and s.isdigit()):
        raise ValueError("digits only")
    if len(s) % 2:
        s += "f"
    return bytes.fromhex(s)

def decode_digits(b: bytes) -> str:
    h = b.hex()
    if h.endswith("f"):
        h = h[:-1]
    if h and not h.isdigit():
        raise ValueError("not packed BCD digits")
    return h
```

| Digits | Bytes |
| --- | --- |
| `"0123"` | `01 23` |
| `"123"` | `12 3F` |
| `"00123"` | `00 12 3F` |
| `""` | (empty) |

A 16-digit card number takes 8 bytes, a 15-digit one (American Express) 8 bytes ending in `F`, a 19-digit one
10 bytes.

## Filling rules

The agent returns the header and secret fields to the extension, which derives the value of each autocomplete
attribute. An attribute whose source is empty is not filled.

| Attribute | Rule | Example |
| --- | --- | --- |
| `cc-name` | `cc_name`; if empty, the non-empty parts of given, additional and family names joined by spaces | JOHN A DOE |
| `cc-given-name` | `cc_given_name`; if empty, all words of `cc_name` but the last (or its only word) | John |
| `cc-additional-name` | `cc_additional_name` | A |
| `cc-family-name` | `cc_family_name`; if empty, the last word of `cc_name` when it has more than one | Doe |
| `cc-number` | `cc_number` | 4111111111111111 |
| `cc-exp` | `MM/YY` from `cc_exp`; `MMYY` when the field's `maxlength` is 4, `MM / YY` or a 4-digit year when the placeholder or length asks for it | 03/28 |
| `cc-exp-month` | `MM`, or the month without leading zero for a `<select>` | 03 |
| `cc-exp-year` | `20YY`, or `YY` when `maxlength` is 2 or the placeholder is `YY` | 2028 |
| `cc-csc` | `cc_csc` | 123 |
| `cc-type` | Brand from the number prefix: American Express (34, 37), Diners Club (300–305, 36, 38, 39), JCB (35), Visa (4), Mastercard (51–55, 22–27), Discover (6011, 644–649, 65), UnionPay (62) | Visa |

`<select>` elements are filled with the first option whose value or text matches one of the candidate values,
ignoring case, spaces and dots (e.g. `amex` for American Express, `3` for March).

## Encoding and decoding rules

Encoder rules:

1. Digit fields contain ASCII digits only (spaces and dashes are removed before encoding); text fields are UTF-8.
2. Reject any field longer than 255 bytes, or a label header longer than 127 bytes (length bytes included).
3. Write each empty field in the middle as a single `0x00` length byte; drop all trailing empty fields.
4. `cc_exp` is exactly 4 digits `MMYY` with month 01–12, or empty. `cc_csc` is 3 or 4 digits, or empty.

Decoder rules:

1. Read LV fields until the data ends; a length that runs past the end of the data is an error.
2. Treat missing trailing fields as empty strings.
3. More fields than defined (4 in the label, 6 in the secret) is an error in this revision.
4. In BCD, strip one trailing `F` nibble; any other nibble above 9 is an error. Text fields must be valid UTF-8.

A credit card secret whose label cannot be decoded is ignored when the card is unlocked (and logged); one whose
secret data cannot be decoded is reported as unreadable when it is filled.

Versioning: changing the meaning or order of an existing field requires a new SUBTYPE.

## Saving a card from a web page

When a form with credit card fields is submitted, the extension sends the card to the agent (`set-credit-card`) only
if the number is valid (12–19 digits, Luhn checksum) and no stored card has the same first and last 4 digits. The
agent checks the number (12–19 digits), the expiry date and the security code (rules above), asks the user to confirm
in its own window, and imports the secret with:

- `descriptor` empty;
- `cc_name` = the submitted cardholder name, or else the given, additional and family names joined by spaces,
  truncated (on a UTF-8 character boundary) to 119 bytes so that the label fits in 127 bytes;
- `cc_first_digits` and `cc_last_digits` = the first and last 4 digits of the number.

## Listing title

The title shown in the card list is built from the header only: the cardholder name (or the descriptor if the name is
empty), then ` - ` and the first and last digits joined by ` **** **** `. Parts that are empty are left out; a label
with all fields empty is shown as `Credit card`.

| Label | Title |
| --- | --- |
| `Personal`, `JOHN A DOE`, `4111`, `1111` | JOHN A DOE - 4111 **** **** 1111 |
| `Work card`, empty name and digits | Work card |
| all empty | Credit card |

## Worked examples

The bytes below were produced and round-tripped by the reference implementation (`seedkeeper_agent/credit_card.py`).

A Visa card with all fields: a 26-byte label and a 26-byte secret.

Input: descriptor "Personal", embossed name JOHN A DOE, number 4111 1111 1111 1111, expiry 03/28, security code 123,
names John / A / Doe.

```
LABEL (26 bytes)
08 50 65 72 73 6f 6e 61 6c                  [0] descriptor        "Personal"
0a 4a 4f 48 4e 20 41 20 44 4f 45            [1] cc_name           "JOHN A DOE"
02 41 11                                    [2] cc_first_digits   "4111"
02 11 11                                    [3] cc_last_digits    "1111"

SECRET (26 bytes)
08 41 11 11 11 11 11 11 11                  [0] cc_number         "4111111111111111"
02 03 28                                    [1] cc_exp            "0328"
02 12 3f                                    [2] cc_csc            "123"
04 4a 6f 68 6e                              [3] cc_given_name     "John"
01 41                                       [4] cc_additional_name "A"
03 44 6f 65                                 [5] cc_family_name    "Doe"
```

An American Express card saved from a page (empty descriptor, no split names): a 20-byte label and a 15-byte secret.
The 15-digit number ends with an `F` filler nibble, and the three name fields are omitted as trailing empty fields.

Input: name MARIE DUPONT, number 3782 822463 10005, expiry 11/27, security code 1234.

```
LABEL (20 bytes)
00                                          [0] descriptor        ""
0c 4d 41 52 49 45 20 44 55 50 4f 4e 54      [1] cc_name           "MARIE DUPONT"
02 37 82                                    [2] cc_first_digits   "3782"
02 00 05                                    [3] cc_last_digits    "0005"

SECRET (15 bytes)
08 37 82 82 24 63 10 00 5f                  [0] cc_number         "378282246310005"
02 11 27                                    [1] cc_exp            "1127"
02 12 34                                    [2] cc_csc            "1234"
```
