# Changelog

What changes for people who use this library. Versions follow
[semantic versioning](https://semver.org); until 1.0, a new minor version can need something from
you, and says so here.

## Unreleased

- A password or token in JSON is also taken out of a command where its quotes are written as `\"`, as they
  are on Windows: `curl -d "{\"password\":\"…\"}"`.
- `[removed]` in the place of a secret isn't taken for one any more.

## 0.1.0

The first version. It needs Flawtrail 0.1.0-beta.12 or newer.

- Sign in with the browser, once, or use a token. The key is kept in the password store of your
  computer.
- Read engagements and findings, hand in findings with proof, import scans, write notes, report to
  the shared inbox, and use what plugins let you do.
- The activity log, for a block of code, a function or a program, with the finding it led to.
  Passwords and tokens are taken out of commands.
- With and without `await`, and with types.
