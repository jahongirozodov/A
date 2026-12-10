"""SEC-20: the one place that knows what a secret looks like.

Every path that may carry text out of the encrypted vault's reach (event log, error answers, diagnostics, exports, reports, saved snapshots)
goes through this module, so a secret has to be hidden once, in one set of rules, and the rules can be tested in one place.

Two layers, both pure (no disk, no network):

* **Field names.** A value stored under a credential-style name (``password``, ``privateKey``, ``community``, ``token``, ``ntlmHash``, …) is replaced.
  Only text, bytes, lists and dictionaries are replaced: a flag such as ``hasPassword: true`` or ``passwordMinLength: 12`` is not a secret and stays.
* **Text shapes.** Free text is searched for the shapes secrets take: PEM private-key blocks (also a cut one), ``Authorization`` / ``Bearer`` / ``Basic``
  values, ``user:password@`` in an address, NTLM ``LM:NT`` hashes, ``key=value`` pairs with a secret-style key (``Password=…;`` in a connection string,
  ``community: …``, ``token=…``), ``snmp-server community …`` and JSON Web Tokens.

What it does not claim: free text that merely *contains* a password in some form no rule describes cannot be found. The rules are conservative for
words that are not secrets (``password: required`` stays). A hit becomes ``[redacted]``; the kind of value is never revealed.
"""
from __future__ import annotations

import re
from functools import lru_cache

REDACTED = "[redacted]"

# Whole field names (compared after dropping ``_``, ``-`` and spaces, case-folded). ``storage.SECRET_FIELDS`` is a subset (tested).
SECRET_NAMES = frozenset({
    "password", "passwd", "pwd", "passphrase", "secret", "clientsecret", "apikey", "accesskey", "secretkey", "accesstoken", "refreshtoken", "authtoken", "idtoken",
    "sessiontoken", "bearertoken", "token", "privatekey", "privatekeypassword", "privatekeypassphrase",
    "authkey", "privkey", "authpassword", "privpassword", "clientkey", "clientkeypassword", "community", "snmpcommunity", "communitystring", "readcommunity", "writecommunity",
    "ntlmhash", "nthash", "lmhash", "passwordhash", "connectionstring", "sharedsecret", "psk", "presharedkey", "licenseblob", "knownhosts",
})
_SUFFIXES = ("password", "passwd", "passphrase", "secret", "apikey", "privatekey", "token", "community")
# Names that hold a credential in a settings record or a log line but are plain identifiers in stored audit evidence: the ONVIF ``token`` of a receiver, a recording
# job or a profile is the id a state row names (``receiverToken``); CAM-08/CAM-10 pair the two. Replacing it would make every receiver look the same and turn a
# recorder's answer into "unknown" after the audit is saved. A bearer token or a JWT in such a field is still found by the text layer.
_EVIDENCE_IDENTIFIER_NAMES = frozenset({"token"})
# Words that follow a secret-style key in ordinary prose or in a harmless setting: ``password: required``. They are not secrets.
_HARMLESS = frozenset({
    "", "0", "1", "true", "false", "yes", "no", "on", "off", "none", "null", "nil", "enabled", "disabled", "required", "optional", "not", "unknown", "empty", "set", "unset",
    "default", "n/a", "na", "-", "*", "***", "****", "x", "[redacted]", "redacted", "hidden", "masked", "present", "missing", "absent", "complexity", "policy", "hash", "length",
    "expired", "expires", "never", "must", "should", "is", "was", "are", "the", "a", "an", "to", "of", "for", "in", "and", "or", "with", "without",
    "yoq", "yo‘q", "bor", "kerak", "talab", "yoqilgan", "o‘chiq", "ochiq", "noma’lum", "bo‘sh", "belgilanmagan",
})

_PEM_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
_PUTTY_KEY = re.compile(r"PuTTY-User-Key-File-\d+:.*?(?:Private-MAC:\s*[0-9a-fA-F]+|\Z)", re.S)
_AUTH_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*)(?:(basic|bearer|negotiate|ntlm|digest|token)\s+)?(\"[^\"]*\"|'[^']*'|[^\s\"',;]+(?:\s*,\s*\w+=\"?[^\",\s]*\"?)*)")
_SCHEME_VALUE = re.compile(r"(?i)\b(bearer|basic|negotiate|ntlm)\s+([A-Za-z0-9._~+/=-]{8,})")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@\"']+):([^\s/@\"']+)@")
_NTLM_PAIR = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{32}:[0-9a-f]{32}(?![0-9a-f])")
_NTLM_LABELLED = re.compile(r"(?i)\b(nt(?:lm)?[ _-]?hash|lm[ _-]?hash|nthash|lmhash)(\s*[=:]\s*)([0-9a-f]{32})(?![0-9a-f])")
_SECRETSDUMP = re.compile(r"(?i)(^|\s)([^\s:]{1,64}:\d{1,10}:)[0-9a-f]{32}:[0-9a-f]{32}(:::)")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_CLOUD_KEYS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b")
_SNMP_CONFIG = re.compile(r"(?i)\b(snmp-server\s+community|rocommunity6?|rwcommunity6?|community\s+string)(\s+)(\"[^\"]*\"|'[^']*'|[^\s\"']+)")
# key=value / key: value / key = "value" with a secret-style key. The key must stand alone (``PasswordComplexity`` and ``MinimumPasswordLength`` do not match).
_KEY_NAMES = (r"password|passwd|passphrase|pwd|secret|client[_-]?secret|shared[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|"
              r"auth[_-]?token|id[_-]?token|session[_-]?token|bearer[_-]?token|token|community|snmp[_-]?community|auth[_-]?key|priv[_-]?key|auth[_-]?password|priv[_-]?password|"
              r"private[_-]?key[_-]?(?:password|passphrase)|private[_-]?key|pre[_-]?shared[_-]?key|psk|ntlm[_-]?hash|connection[_-]?string")
_KEY_VALUE = re.compile(r"(?i)(?<!\w)((?:[\"']?)(?:" + _KEY_NAMES + r")(?:[\"']?))(\s*(?:=|:|=>)\s*)(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s;,&\"'<>]+)")


_NAME_SEPARATORS = re.compile(r"[\s_.-]+")


def _field_key(name) -> str:
    return _NAME_SEPARATORS.sub("", str(name)).casefold()


def secret_name_kind(name) -> str | None:
    """``"exact"`` for a name of the credential list, ``"suffix"`` for a name that merely ends in password/token/secret/…, else None."""
    return _name_kind(name if isinstance(name, str) else str(name))


@lru_cache(maxsize=16384)
def _name_kind(name: str) -> str | None:
    # A snapshot repeats the same few hundred field names tens of thousands of times; the verdict for a name never changes, so it is computed once.
    key = _field_key(name)
    if not key:
        return None
    if key in SECRET_NAMES:
        return "exact"
    if key.startswith(("has", "is", "no", "show", "require", "min", "max", "use", "enable", "allow", "last", "count")):
        return None  # hasPassword, passwordRequired…: flags and limits, not values
    return "suffix" if key.endswith(_SUFFIXES) else None


def is_secret_name(name) -> bool:
    """True for a field name that holds a secret (the whole name, or a name that ends in password/token/secret/…)."""
    return secret_name_kind(name) is not None


def _harmless(value: str) -> bool:
    text = value.strip().strip("\"'").strip().casefold()
    return text in _HARMLESS or (len(text) <= 1)


def _mask_pair(match):
    key, joiner, value = match.group(1), match.group(2), match.group(3)
    if _harmless(value):
        return match.group(0)
    quote = value[0] if value[0] in "\"'" else ""
    return f"{key}{joiner}{quote}{REDACTED}{quote}"


_QUICK = re.compile(r"(?i)pass|pwd|secret|api[_-]?key|access[_-]?key|token|community|private|authorization|bearer|basic\s|negotiate|ntlm|nthash|lmhash|://|[0-9a-f]{32}|eyJ|AKIA|ASIA|gh[pousr]_|xox|psk|connection|puTTY|auth[_-]?key|priv[_-]?key")


_QUICK_ASCII = re.compile(_QUICK.pattern.replace("(?i)", "", 1).lower())


def redact_text(text, limit: int | None = None, *, generic: bool = True):
    """``text`` with every secret shape replaced by ``[redacted]``. Anything that is not text is returned unchanged; ``limit`` shortens the result.

    ``generic=False`` keeps only the shapes that are secrets whatever the words around them are (private-key blocks, ``user:password@``, hash pairs, header values, tokens);
    it leaves ``key=value`` pairs alone. Stored audit evidence uses it, because a ``key=value`` rule can change what a configuration line means."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not isinstance(text, str) or not text:
        return text
    # The cheap look: most stored strings are identifiers and short sentences with no secret word in them. For plain ASCII text a lower-cased copy and a
    # case-sensitive pattern give exactly the answer of the case-insensitive one (and cost less than half); other text keeps the full check.
    if not (_QUICK_ASCII.search(text.lower()) if text.isascii() else _QUICK.search(text)):
        return text[:limit] if limit is not None else text
    value = text
    value = _PEM_BLOCK.sub(REDACTED, value)
    value = _PUTTY_KEY.sub(REDACTED, value)
    value = _AUTH_HEADER.sub(lambda m: f"{m.group(1)}{m.group(2)}{(m.group(3) + ' ') if m.group(3) else ''}{REDACTED}", value)
    if generic:
        value = _SCHEME_VALUE.sub(lambda m: f"{m.group(1)} {REDACTED}", value)
    value = _URL_USERINFO.sub(lambda m: f"{m.group(1)}:{REDACTED}@", value)
    value = _SECRETSDUMP.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(3)}", value)
    value = _NTLM_LABELLED.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value)
    value = _NTLM_PAIR.sub(REDACTED, value)
    value = _SNMP_CONFIG.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value)
    value = _JWT.sub(REDACTED, value)
    value = _CLOUD_KEYS.sub(REDACTED, value)
    if generic:
        value = _KEY_VALUE.sub(_mask_pair, value)
    if limit is not None and len(value) > limit:
        value = value[:limit]
    return value


def redact_value(value, *, names: bool = True, text: bool = True, evidence: bool = False, _depth: int = 0):
    """A copy of ``value`` (dictionaries, lists, tuples, strings) with credential-named fields and secret-shaped text replaced.

    ``names`` switches the field-name layer, ``text`` the text layer. ``evidence=True`` is the gentle mode for stored audit evidence: only names of the credential list
    (not names that merely end in ``password``, and not ``token``, which evidence uses as an identifier) and only the shapes that are secrets in any context
    (``redact_text(generic=False)``). A record that this mode does change no longer hashes to the ``sha256`` it was created with; integrity checks then treat it as changed.
    Depth is bounded, so a self-referencing structure cannot hang a caller."""
    if _depth > 64:
        return REDACTED
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            kind = secret_name_kind(key) if names else None
            if evidence and kind == "exact" and _field_key(key) in _EVIDENCE_IDENTIFIER_NAMES:
                # An identifier is short and plain, so the full text rules (``Bearer …``, ``key=value``) cannot harm it; a value in a secret shape is still hidden.
                result[key] = redact_text(item) if text and isinstance(item, (str, bytes)) else redact_value(item, names=names, text=text, evidence=evidence, _depth=_depth + 1)
                continue
            # A name of the credential list hides any value that is present (a number too); a name that only ends in "password" hides text and containers.
            if kind == "exact" and item not in (None, "", False, [], {}, ()):
                result[key] = REDACTED
            elif kind == "suffix" and not evidence and isinstance(item, (str, bytes, bytearray, list, tuple, dict)) and item not in ("", [], {}, ()):
                result[key] = REDACTED
            else:
                result[key] = redact_value(item, names=names, text=text, evidence=evidence, _depth=_depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(item, names=names, text=text, evidence=evidence, _depth=_depth + 1) for item in value]
    if isinstance(value, (bytes, str)):
        return redact_text(value, generic=not evidence) if text else value
    return value


def contains_secret(value, *, text: bool = True) -> bool:
    """True when ``redact_value`` would change ``value`` (used by sweeps and tests: a clean value is returned equal to itself)."""
    return redact_value(value, text=text) != value


def safe_message(error, limit: int = 300) -> str:
    """The text of an exception for a log line or an answer: redacted and short. The exception type alone when its text is empty."""
    text = redact_text(str(error), limit) if str(error) else ""
    return text or type(error).__name__
