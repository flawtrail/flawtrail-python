"""The cases of Flawtrail itself (packages/core/test/activity-log.test.ts), so that every tool
hides the same."""

from __future__ import annotations

import time

import pytest

from flawtrail import without_secrets

NTLM = "31d6cfe0d16ae931b73c59d7e0c089c0"
FOUND = [
    (
        "curl -H 'Authorization: Bearer abc.def' https://shop.example",
        "curl -H 'Authorization: Bearer …' https://shop.example",
        ["an Authorization header"],
    ),
    (
        "curl -u admin:Hunter2 https://shop.example",
        "curl -u admin:… https://shop.example",
        ["a password"],
    ),
    (
        "curl https://admin:Hunter2@shop.example/x",
        "curl https://admin:…@shop.example/x",
        ["a password"],
    ),
    (
        "curl -b 'sid=9f8e7d; theme=dark' https://shop.example",
        "curl -b 'sid=…' https://shop.example",
        ["a cookie"],
    ),
    (
        "nxc smb 10.0.4.0/24 -u svc -p 'Winter2026!' --shares",
        "nxc smb 10.0.4.0/24 -u svc -p '…' --shares",
        ["a password"],
    ),
    (f"nxc smb 10.0.4.5 -u svc -H {NTLM}", "nxc smb 10.0.4.5 -u svc -H …", ["a password hash"]),
    (
        "mysql -h db.example -u root -pS3cret shop",
        "mysql -h db.example -u root -p… shop",
        ["a password"],
    ),
    (
        "secretsdump.py corp/svc:Winter2026@10.0.4.5",
        "secretsdump.py corp/svc:…@10.0.4.5",
        ["a password"],
    ),
    (
        f"psexec.py -hashes aad3b435b51404eeaad3b435b51404ee:{NTLM} corp/svc@10.0.4.5",
        "psexec.py -hashes … corp/svc@10.0.4.5",
        ["a password hash"],
    ),
    (
        "sqlmap -u https://shop.example/?id=1 --password=abc123 --api-key k-123",
        "sqlmap -u https://shop.example/?id=1 --password=… --api-key …",
        ["a password", "a key"],
    ),
    (
        "xfreerdp /u:svc /p:Winter2026 /v:10.0.4.5",
        "xfreerdp /u:svc /p:… /v:10.0.4.5",
        ["a password"],
    ),
    (
        '{"username":"svc","password":"Winter2026","token":"t-12345"}',
        '{"username":"svc","password":"…","token":"…"}',
        ["a password", "a token"],
    ),
    (
        r'curl -d "{\"user\":\"svc\",\"password\": \"Winter2026\"}" https://shop.example',
        r'curl -d "{\"user\":\"svc\",\"password\": \"…\"}" https://shop.example',
        ["a password"],
    ),
    ("export DB_PASSWORD=Winter2026", "export DB_PASSWORD=…", ["a password"]),
    (
        "PGPASSWORD=Winter2026 psql -h db.example shop",
        "PGPASSWORD=… psql -h db.example shop",
        ["a password"],
    ),
    (
        "SSHPASS=Winter2026 sshpass -e ssh svc@10.0.4.5",
        "SSHPASS=… sshpass -e ssh svc@10.0.4.5",
        ["a password"],
    ),
    (
        'nxc smb 10.0.4.5 --password "a cold winter" --shares',
        'nxc smb 10.0.4.5 --password "…" --shares',
        ["a password"],
    ),
    (
        "PGPASSWORD='a cold winter' psql --token='x y'",
        "PGPASSWORD='…' psql --token='…'",
        ["a token", "a password"],
    ),
    (
        "GET /reset?token=8d7f6a&next=/ HTTP/1.1",
        "GET /reset?token=…&next=/ HTTP/1.1",
        ["a token"],
    ),
    (
        "id eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl ok",
        "id … ok",
        ["a token"],
    ),
    ("aws AKIAIOSFODNN7EXAMPLE", "aws …", ["a key"]),
    (
        "Set-Cookie: sid=9f8e7d; Path=/; HttpOnly",
        "Set-Cookie: sid=…; Path=/; HttpOnly",
        ["a cookie"],
    ),
    ("Cookie: sid=9f8e7d; theme=dark", "Cookie: sid=…", ["a cookie"]),
    # Not in the test of Flawtrail.
    (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN RSA PRIVATE KEY-----…\n-----END RSA PRIVATE KEY-----\n",
        ["a private key"],
    ),
]


@pytest.mark.parametrize(("raw", "text", "found"), FOUND, ids=[raw[:40] for raw, _, _ in FOUND])
def test_they_are_found(raw: str, text: str, found: list[str]) -> None:
    assert without_secrets(raw) == (text, found)
    # Once taken out, there is nothing left to say.
    assert without_secrets(text) == (text, [])


@pytest.mark.parametrize(
    "raw",
    [
        "nmap -p 80,443 -sV 10.0.4.0/24",
        "nmap -p- 10.0.4.5",
        "nxc smb 10.0.4.5 -p 445",
        "ffuf -w passwords.txt -u https://shop.example/FUZZ",
        "hydra -L users.txt -P passwords.txt ssh://10.0.4.5",
        'curl -H "Authorization: Bearer $TOKEN" https://shop.example',
        'curl -H "Authorization: Bearer [removed]" https://shop.example',
        "curl -u admin:$PASSWORD https://shop.example",
        "The password policy asks for 8 characters. Password: required",
        "Password:\nWelcome to the server",
        "ssh svc@10.0.4.5",
        "git clone https://git.example/token.git",
        "",
    ],
)
def test_they_are_not_seen_where_there_are_none(raw: str) -> None:
    assert without_secrets(raw) == (raw, [])


def test_looking_for_them_is_fast() -> None:
    started = time.perf_counter()
    for text in [
        "a" * 10_000,
        " " * 10_000,
        "-p " * 3000,
        "eyJ" * 3000,
        "://" * 3000,
        "-----BEGIN PRIVATE KEY-----" * 350,
        "cookie:" * 1400,
        "a/b:" * 2500,
    ]:
        without_secrets(f"nxc {text}")
    assert time.perf_counter() - started < 5


def test_a_space_that_came_from_a_web_page() -> None:
    assert without_secrets("curl\u00a0--password\u00a0Hunter2\u00a0x").text == (
        "curl\u00a0--password\u00a0…\u00a0x"
    )
