"""Passwords and tokens in a command, or in what it answered.

They would end up in a log that a whole team reads and that goes into backups. The patterns
are those of Flawtrail itself (``packages/core/src/secrets.ts``), in the same order, so that
every tool hides the same. They only find what looks like a secret: that nothing was found is
no promise.
"""

from __future__ import annotations

import re
from typing import NamedTuple


class Cleaned(NamedTuple):
    """A text without its secrets, and what they were."""

    text: str
    """The text with ``…`` where each one was."""
    found: list[str]
    """What was found, in words, each once: "a password", "a cookie"."""


class _Pattern(NamedTuple):
    what: str
    # Two groups: what stays, and the secret.
    re: re.Pattern[str]
    # Whether the whole text is one where this means something.
    when: re.Pattern[str] | None = None


# The patterns are JavaScript's. There \w and \b know ASCII only, but \s knows every space, such as
# the one that comes along when you copy a command from a web page.
_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_PIECE = re.compile(r"\\.|\[(?:\\.|[^\]\\])*\]")


def _spaces(m: re.Match[str]) -> str:
    piece = m.group(0)
    return f"[{_SPACE}]" if piece == r"\s" else piece.replace(r"\s", _SPACE)


def _any_case(pattern: str) -> re.Pattern[str]:
    return re.compile(_PIECE.sub(_spaces, pattern), re.ASCII | re.IGNORECASE)


def _exact(pattern: str) -> re.Pattern[str]:
    return re.compile(_PIECE.sub(_spaces, pattern), re.ASCII)


# Already taken out, or where one goes: …, ***, $TOKEN, {token}, <token>, FUZZ, ^PASS^, REDACTED.
_NOTHING = _any_case(
    r"(?:…|\.{3}|\*+|x{3,}|[${<][^\r\n\u2028\u2029]*|%\w+%|\^\w+\^|FUZZ\w*|\[?(?:redacted|removed)\]?"
    r"|true|false|null|none|undefined|required|optional|yes|no|on|off)"
)

# Tools where -p takes a password. For most others it is a port.
_LOGS_IN = _any_case(
    r"(?:^|[\s/\\|;&(])(?:nxc|netexec|crackmapexec|cme|evil-winrm|smbmap|sshpass|mysql|mysqldump"
    r"|mongo|mongosh|certipy(?:-ad)?|bloodhound(?:-python|\.py)?|bloodyad|kerbrute|wfuzz|medusa"
    r"|ncrack|hydra|xfreerdp|wmiexec|psql)(?:\.py|\.exe)?(?=\s)"
)

_NAMES = (
    r"(?:pg|ssh)?pass(?:word|wd|phrase)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?key(?:[_-]?id)?"
    r"|secret[_-]?(?:access[_-]?)?key|private[_-]?key"
    r"|(?:access|refresh|id|auth|bearer|session|csrf|api)[_-]?token|token|session(?:[_-]?id)?"
    r"|jsessionid|phpsessid|passord"
)
_VALUE = r"""[^\s"'&;,<>\\]{3,400}"""

_PATTERNS = [
    _Pattern(
        "a private key",
        _exact(
            r"(-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----)([\s\S]{1,8000}?)(?=-----END|\Z)",
        ),
    ),
    _Pattern(
        "an Authorization header",
        _any_case(
            r"""(\b(?:proxy-)?authorization\s{0,5}[:=]\s{0,5}["']?"""
            r"""(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)\s{1,5})?)"""
            r"""([^\s"'\r\n][^"'\r\n]{2,4000})"""
        ),
    ),
    # The name and flags of a cookie that is set can be the finding.
    _Pattern(
        "a cookie",
        _any_case(
            r"""(\bset-cookie\s{0,5}:\s{0,5}[^=\s;"']{1,100}=)([^;"'\r\n]{3,4000})""",
        ),
    ),
    _Pattern(
        "a cookie",
        _any_case(
            r"""((?<!set-)\bcookie\s{0,5}:\s{0,5}[^=\s;"']{1,100}=)([^"'\r\n]{3,4000})""",
        ),
    ),
    _Pattern(
        "a cookie",
        _exact(
            r"""((?:^|\s)(?:-b|--cookie)(?:=|\s{1,5})["'][^=\s;"']{1,100}=)([^"'\r\n]{3,4000})""",
        ),
    ),
    _Pattern(
        "a cookie",
        _exact(
            r"""((?:^|\s)(?:-b|--cookie)(?:=|\s{1,5})[^=\s;"']{1,100}=)([^"'\s]{3,4000})""",
        ),
    ),
    _Pattern(
        "a key",
        _any_case(
            r"(\b(?:x-)?(?:api-key|auth-token|access-token|csrf-token|xsrf-token"
            r"|amz-security-token)\s{0,5}:\s{0,5})"
            r"""([^\s"'\r\n]{3,1000})"""
        ),
    ),
    _Pattern(
        "a password",
        _any_case(
            r"""(\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@"']{1,100}:)([^\s/@"']{1,200})(?=@)""",
        ),
    ),
    _Pattern("a token", _exact(r"(\b)(eyJ[\w-]{5,2000}\.[\w-]{5,4000}(?:\.[\w-]{0,2000})?)")),
    _Pattern(
        "a key",
        _exact(
            r"(\b)((?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,255}|github_pat_\w{20,255}"
            r"|glpat-[\w-]{20,100}|xox[abeoprs]-[\w-]{10,250}|AIza[\w-]{35}"
            r"|sk[-_](?:live_|test_)?[\w-]{20,200}|(?:mca|mcr|mcc)_[\w-]{20,100}|npm_\w{30,60})"
        ),
    ),
    _Pattern("a password hash", _any_case(r"(\b)([0-9a-f]{32}:[0-9a-f]{32})(?![0-9a-f])")),
    _Pattern(
        "a password hash",
        _exact(
            r"(\$(?:krb5(?:tgs|asrep|pa)|2[aby]|6|5|1|y|argon2\w{0,2}|NT)\$)"
            r"([\w$*./@+=:,-]{8,8000})"
        ),
    ),
    _Pattern(
        "a password hash",
        _any_case(
            r"""((?:^|\s)-H\s{0,5}["']?)(:?[0-9a-f]{32})(?![0-9a-f])""",
        ),
    ),
    # In quotes one can have spaces: --password "…", password="…". A sentence in JSON is none.
    *(
        _Pattern("a password", _any_case(rf"{before}{q})([^{q}\r\n]{{3,400}})(?={q})"))
        for q in ('"', "'")
        for before in (
            r"((?:^|\s)--?(?:[\w-]{1,30}-)?"
            r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|hashes)(?:=|\s{1,5})",
            rf"((?:^|[^\w-]|_)(?:{_NAMES})=",
        )
    ),
    # --password=…, --token …, /p:…
    _Pattern(
        "a password",
        _any_case(
            r"((?:^|\s)--?(?:[\w-]{1,30}-)?"
            r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api-?key|hashes)"
            rf"""(?:=|\s{{1,5}})["']?)({_VALUE})"""
        ),
    ),
    _Pattern("a password", _any_case(r"""((?:^|\s)/p(?:ass(?:word)?)?:["']?)([^\s"']{1,200})""")),
    # curl -u name:…
    _Pattern(
        "a password",
        _exact(
            r"""((?:^|\s)(?:-u|--user|--proxy-user)(?:=|\s{0,5})["']?[^\s:"']{1,100}:)"""
            r"""(?!//)([^\s"']{1,200})"""
        ),
    ),
    _Pattern(
        "a password",
        _exact(r"""((?:^|\s)-p\s{0,5}["']?)([^\s"']{3,200})"""),
        when=_LOGS_IN,
    ),
    # Impacket: domain/name:…@host
    _Pattern(
        "a password",
        _exact(
            r"""((?:^|\s)["']?[\w.-]{1,100}/[\w.$-]{1,100}:)([^\s@"']{1,200})(?=@)""",
        ),
    ),
    # password=…, "token": "…", also as \"token\": \"…\" inside other quotes
    _Pattern(
        "a password",
        _any_case(
            rf"""((?:^|[^\w-]|_)(?:{_NAMES})(?:\\?["'])?"""
            rf"""[ \t]{{0,3}}(?:=|:)[ \t]{{0,3}}(?:\\?["'])?)({_VALUE})""",
        ),
    ),
]

_TOKEN_NAMES = _any_case(r"token|session|sessid|key|csrf")
_KEY = _any_case("key")
_SCHEME = _any_case(r"^(?:bearer|basic|digest|negotiate|ntlm|token|apikey)\s+")
_AROUND = _exact(r"^\s+|\s+\Z")
_PORTS = _exact(r"[\d,-]+")


def without_secrets(text: str) -> Cleaned:
    """The text without what looks like a password, a token or a key, and what that was.

    >>> without_secrets("curl -u admin:Hunter2 https://shop.example")
    Cleaned(text='curl -u admin:… https://shop.example', found=['a password'])
    """
    found: dict[str, None] = {}
    clean = text
    for what, pattern, when in _PATTERNS:
        if when and not when.search(text):
            continue

        # Bound here, because the loop goes on.
        def take_out(m: re.Match[str], what: str = what, only_some: bool = when is not None) -> str:
            before, secret = m.group(1), m.group(2)
            bare = _SCHEME.sub("", _AROUND.sub("", secret), count=1)
            if _NOTHING.fullmatch(bare) or bare.startswith("…"):
                return m.group(0)
            # Ports after -p, for a tool that takes both.
            if only_some and _PORTS.fullmatch(bare):
                return m.group(0)
            if what == "a password" and _TOKEN_NAMES.search(before):
                what = "a key" if _KEY.search(before) else "a token"
            found[what] = None
            return before + ("…\n" if what == "a private key" else "…")

        clean = pattern.sub(take_out, clean)
    return Cleaned(clean if found else text, list(found))
