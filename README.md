<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/flawtrail/flawtrail-python/main/.github/banner-dark.png">
  <img src="https://raw.githubusercontent.com/flawtrail/flawtrail-python/main/.github/banner-light.png" alt="Flawtrail for Python, with a few lines that keep the activity log and add proof to a finding">
</picture>

# Flawtrail for Python

Hand in pentest findings with proof, and keep the activity log, from your own scripts and tools.
[Flawtrail](https://flawtrail.com) is where the pentest is kept: findings, proof, reports and
fixes.

```python
from flawtrail import Flawtrail

ft = Flawtrail.sign_in("https://pentest.example.com")
engagement = ft.engagements.get("PT-26-014")

with engagement.log("ffuf", target="shop.example") as entry:
    ...  # your own work
    entry.outcome = "3 hidden pages"

finding = engagement.findings.create(
    "Any customer can read the orders of others",
    severity="high",
    affected="GET /api/orders/{id}",
)
finding.evidence.add("shot.png", caption="The order of somebody else")
```

It needs Python 3.10 or newer, and Flawtrail 0.1.0-beta.12 or newer. It talks to the address you
give it and to nothing else: no statistics, and no check for updates.

## The first minute

```sh
pip install "flawtrail[sign-in]"
```

This is the library, for your own code. For the command `flawtrail` in a terminal, take the
[command line tool](https://github.com/flawtrail/flawtrail-go): `pipx install flawtrail-cli`.

```python
from flawtrail import Flawtrail

ft = Flawtrail.sign_in("https://pentest.example.com")
print(ft.me().name)
for engagement in ft.engagements.list():
    print(engagement.code, engagement.title)
```

Your browser opens. Choose which engagements this may reach, and press **Allow**. The next time it
is remembered, and nothing opens.

When Flawtrail says that you may not connect a tool, ask an administrator: it is under *Settings,
Agents and tokens, Connected apps*. They can also make a token for you.

### With a token, for a pipeline

You can leave out `[sign-in]` here. Make an agent under *Settings, Agents and tokens*, issue a
token, and put the agent on the team of the engagement.

```sh
export FLAWTRAIL_URL=https://pentest.example.com
export FLAWTRAIL_TOKEN=sk_…
```

```python
ft = Flawtrail()  # or Flawtrail("https://pentest.example.com", token=…)
```

`FLAWTRAIL_TOKEN` is only sent to the address in `FLAWTRAIL_URL`.

### Write in my name

What you send waits in triage, under the name of your program. For a tool that you work in
yourself, ask to write in your name:

```python
ft = Flawtrail.sign_in(url, app="Order checker", write_in_my_name=True)
```

The page then has that choice, and you have to tick it. Findings become your own drafts, you can
add proof to every finding you may edit, and the activity log has your name. It also reaches
engagements that are kept away from AI, which another sign-in doesn't. Never ask for it when an AI
uses your program: nobody reads along before the finding is yours.

## Findings and proof

```python
from flawtrail import Proof

finding = engagement.findings.create(
    "The login page has no limit on attempts",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cwe=307,
    affected=["https://shop.example/login"],
    description="You can try passwords for as long as you like.",
    evidence=[
        "shot.png",
        Proof.http(request, response, caption="The hundredth attempt"),
        Proof.text(output, caption="What the script said"),
    ],
    fingerprint="my-scanner:login-limit:shop.example",
)
print(finding.message)  # where it went: triage, a draft, or added to one that was there
```

- With the same `fingerprint`, a second finding is added to the first. So a script can run twice.
- A file can be a picture (PNG, JPEG, GIF, WebP), a PDF or text. Pictures and PDFs can have 25 MB,
  and text 65,536 characters.
- `internal=True` keeps proof out of the report. **Nothing is taken out of proof for you**: leave
  out real passwords, tokens and personal data.
- `engagement.findings.list()`, `.list("triage")` and `.get("F-02")` read what is there, and
  `finding.read()` has the newest version with all of its text.

`engagement.import_scan("results.jsonl")` hands in the export of Burp Suite, Nessus, Nuclei, OWASP
ZAP or a SARIF file. `engagement.notes.add("…")` writes what you ruled out, for the next person.

Read `engagement.in_scope`, `engagement.out_of_scope` and `engagement.rules` before you test.

## The activity log

It has what was run: with which tool, against what, and when. When a customer asks *was that you?*,
somebody looks there.

```python
# For as long as the block lasts. The end is written too when an error flies through.
with engagement.log("ffuf", command=command, target="shop.example") as entry:
    entry.outcome = "3 hidden pages"
    # What it led to: the entry then has a link to the finding.
    entry.finding = engagement.findings.create("Anybody can download the backups")


# Every call of a function.
@engagement.log("order check", target="shop.example")
def check(order: int) -> None: ...


# A program: the command, when it started and ended, and its exit code.
done = engagement.run(["nmap", "-sV", "10.20.3.14"], target="10.20.3.14")

# What you did earlier, and what is there.
engagement.log.add(Activity("Burp Repeater", started_at=then, target="shop.example"))
for entry in engagement.log.read(since=yesterday, text="nmap"):
    print(entry.started_at, entry.tool, entry.outcome)
```

Nothing starts when the start can't be written: then the engagement is closed, or you aren't on it.
When an error ends the block, the log has only its kind, such as `ValueError`, because its message
can have anything in it. `engagement.run` shows what the program says in your terminal.
`capture=True` gives it to you, and `log_output=True` also writes it in the log.

`read` gives the newest first and asks for more when you get there, so you can stop early.

### Passwords and tokens in commands

They are replaced with `…` before anything is sent: in the command, target, account, description,
output and outcome of an entry. These are found, the same as in the Flawtrail command line:

- `--password`, `--token`, `--secret`, `--api-key` and the like, `/p:`, and `-p` for tools that log
  in with it, such as `nxc`, `mysql` and `evil-winrm`;
- `-u name:password`, and `domain/name:password@host` as Impacket has it;
- an address with a password in it, such as `https://name:password@host`;
- `Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` headers, and `-b` of curl;
- names such as `password=` and `access_token=`, in an address or in JSON;
- keys that you can tell by how they look: JSON Web Tokens, AWS, GitHub, GitLab, Slack, Google, npm
  and Flawtrail;
- password hashes, and private keys.

They only find what looks like a secret. Read a command yourself when it matters.
`without_secrets(text)` does the same for a text of yours, and says what it found.

## With await

`AsyncFlawtrail` has the same methods with the same words.

```python
from flawtrail import AsyncFlawtrail

async with AsyncFlawtrail() as ft:
    engagement = await ft.engagements.get("PT-26-014")
    async with engagement.log("ffuf", target="shop.example"):
        ...
    async for entry in engagement.log.read():
        print(entry.tool)
```

## When something goes wrong

Every error is a `FlawtrailError` and says what to do. When Flawtrail says no, it is an `ApiError`
with its own words in `message`, and the `status`:

| Error | When |
|---|---|
| `BadRequest` | Something you sent is wrong. `issues` has each field |
| `KeyRefused`, `NotSignedIn` | The token or the sign-in doesn't work any more |
| `NotAllowed` | The token only reads, or you may not do this |
| `NotFound` | It isn't there, or you can't reach it. Flawtrail doesn't say which |
| `Conflict` | The engagement or the finding takes no more changes |
| `TooManyRequests`, `ServerError` | Also after waiting and trying again |
| `CannotConnect` | Nobody answered, or the connection broke |

Reading is tried again when the connection breaks or the server is busy, and so are entries of the
activity log, because each has a key of its own. A finding, proof, a note or a scan is only sent
again when it can't have arrived. When the error says that it may have, look before you send it
again.

`Flawtrail(retries=0)` turns that off, and `timeout=` is in seconds. With your own certificate
authority, give its file: `ca="our-ca.pem"`. Checking certificates can't be turned off, and only
`https` works, except on your own computer.

## What is stored where

| What | Where |
|---|---|
| The sign-in | The password store of your computer: Windows Credential Manager, the macOS Keychain, or Secret Service or KWallet on Linux. The entry starts with `flawtrail-python` |
| A token | Nowhere. You give it, or it is in the environment |
| Findings, proof and scope | Nowhere. They are only in the memory of your program |
| An empty file per sign-in | `flawtrail-python` in `%LOCALAPPDATA%`, `~/Library/Caches` or `~/.cache`. Programs take turns with it when they renew the same key |

Each `app` name has a sign-in of its own, and so do `read_only` and `write_in_my_name`. Several
programs can use the same one at the same time. `ft.sign_out()` ends it here and in Flawtrail.
There, *Your account, Connected apps* shows what you connected and can end it too.

On a computer without a password store, signing in says so, and never writes a file instead.
`remember=False` keeps the key only while your program runs. `remember=` also takes an object of
your own with `get`, `set` and `delete`.

## Examples

They are in [examples](https://github.com/flawtrail/flawtrail-python/tree/main/examples), and the tests run them.

| File | What it does |
|---|---|
| [csv_to_findings.py](https://github.com/flawtrail/flawtrail-python/blob/main/examples/csv_to_findings.py) | Turns a CSV file into findings. Try it with [findings.csv](https://github.com/flawtrail/flawtrail-python/blob/main/examples/findings.csv) |
| [add_proof.py](https://github.com/flawtrail/flawtrail-python/blob/main/examples/add_proof.py) | Adds screenshots, PDFs and text to a finding, in your name if you let it |
| [in_ci.py](https://github.com/flawtrail/flawtrail-python/blob/main/examples/in_ci.py) | Runs a scanner in a pipeline, logs it, and hands in what it found |

In GitHub Actions:

```yaml
- run: pip install flawtrail
- run: >
    python in_ci.py PT-26-014 shop.example found.jsonl --
    nuclei -u https://shop.example -jsonl -o found.jsonl
  env:
    FLAWTRAIL_URL: ${{ secrets.FLAWTRAIL_URL }}
    FLAWTRAIL_TOKEN: ${{ secrets.FLAWTRAIL_TOKEN }}
```

## Everything else

Every call of the REST API is here. `ft.inbox` hands in a report from outside, `ft.tools` uses what
plugins let you do, and `ft.requests` shows what people answered. Your editor knows all names and
types. What a newer Flawtrail sends and this version doesn't know is in `raw`.

[How to help](https://github.com/flawtrail/flawtrail-python/blob/main/CONTRIBUTING.md), [security](https://github.com/flawtrail/flawtrail-python/blob/main/SECURITY.md) and [what changed](https://github.com/flawtrail/flawtrail-python/blob/main/CHANGELOG.md). The
licence is [MIT](https://github.com/flawtrail/flawtrail-python/blob/main/LICENSE).
