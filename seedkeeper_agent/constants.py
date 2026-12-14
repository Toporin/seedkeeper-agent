"""Constants shared by the agent, the shim and the installer."""

# Native messaging host name. Must match keepassClient.nativeHostName in the extension.
NATIVE_HOST_NAME = "com.satochip.seedkeeper_agent"
APP_DIR_NAME = "seedkeeper-agent"

# Extensions allowed to start the native messaging host, written in the manifests by install.register(). Other IDs
# (e.g. an unpacked extension without the development key) are added with 'install --chrome-id' and kept in config.json.
EXTENSION_IDS = {
    "chromium": [
        "jlipdgpflfkilfgppjnofigkonfdclcj",  # Chrome Web Store
        "lgipcglbniekndbdmikjegecnblhbihl",  # Edge Add-ons
        # Development ID: from the "key" in seedkeeper-browser's Chromium manifests, so the unpacked extension from
        # that repository is allowed as is (the store packages have no key)
        "pgfmlbadpmamehfoapmdpjjlalimbmfb",
    ],
    "firefox": ["seedkeeper-browser@satochip.io"],
}
# Shown in the welcome window; the store pages replace these once the extension is published
EXTENSION_DOWNLOAD_URL = "https://github.com/Toporin/seedkeeper-browser/releases"
AGENT_DOWNLOAD_URL = "https://github.com/Toporin/Seedkeeper-agent/releases"

# Largest message accepted on the agent socket and from the browser (spec: 1 MB).
MAX_MESSAGE_SIZE = 1024 * 1024

# Seedkeeper applet constants (Seedkeeper-Applet Specifications.md, v0.2).
SECRET_TYPE_PASSWORD = 0x90
SECRET_TYPE_MASTER_PASSWORD = 0x91
SECRET_TYPE_CREDIT_CARD = 0xC2  # credit_card.py
SECRET_TYPE_IDENTITY = 0xC3  # identity.py
EXPORT_ALLOWED = 0x01  # plaintext or encrypted export
EXPORT_SECURE_ONLY = 0x02  # encrypted export only (the applet then refuses derivation)
EXPORT_MASK = 0x03
MAX_LABEL_BYTES = 127  # MAX_LABEL_SIZE in SeedKeeper.java
MAX_FIELD_BYTES = 255  # a password is prefixed by a 1-byte length


class ErrorCode:
    """keepassxc-protocol error codes, as defined in the extension's kpErrors."""

    UNKNOWN_ERROR = 0
    DATABASE_NOT_OPENED = 1
    DATABASE_HASH_NOT_RECEIVED = 2
    CLIENT_PUBLIC_KEY_NOT_RECEIVED = 3
    CANNOT_DECRYPT_MESSAGE = 4
    TIMEOUT_OR_NOT_CONNECTED = 5
    ACTION_CANCELLED_OR_DENIED = 6
    PUBLIC_KEY_NOT_FOUND = 7
    ASSOCIATION_FAILED = 8
    KEY_CHANGE_FAILED = 9
    ENCRYPTION_KEY_UNRECOGNIZED = 10
    NO_SAVED_DATABASES_FOUND = 11
    INCORRECT_ACTION = 12
    EMPTY_MESSAGE_RECEIVED = 13
    NO_URL_PROVIDED = 14
    NO_LOGINS_FOUND = 15
    NO_VALID_UUID_PROVIDED = 18


ERROR_MESSAGES = {
    ErrorCode.UNKNOWN_ERROR: "Unknown error",
    ErrorCode.DATABASE_NOT_OPENED: "Seedkeeper card is locked or not inserted",
    ErrorCode.DATABASE_HASH_NOT_RECEIVED: "Card identifier not received",
    ErrorCode.CLIENT_PUBLIC_KEY_NOT_RECEIVED: "Client public key not received",
    ErrorCode.CANNOT_DECRYPT_MESSAGE: "Cannot decrypt message",
    ErrorCode.ACTION_CANCELLED_OR_DENIED: "Action cancelled or denied",
    ErrorCode.ASSOCIATION_FAILED: "Association failed",
    ErrorCode.INCORRECT_ACTION: "Action not supported by the Seedkeeper Agent",
    ErrorCode.EMPTY_MESSAGE_RECEIVED: "Empty message received",
    ErrorCode.NO_URL_PROVIDED: "No URL provided",
    ErrorCode.NO_LOGINS_FOUND: "No logins found",
    ErrorCode.NO_VALID_UUID_PROVIDED: "Invalid entry id",
}
