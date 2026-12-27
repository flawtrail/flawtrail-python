# Security

This library handles keys to a Flawtrail, and what goes through it are open weaknesses. Reports
about its own are very welcome.

**Please don't open a public issue.** Report it where Flawtrail's are reported: go to
[github.com/flawtrail/flawtrail](https://github.com/flawtrail/flawtrail), then the **Security** tab
and **Report a vulnerability**. Only the maintainers see what you write there. Its
[SECURITY.md](https://github.com/flawtrail/flawtrail/blob/main/SECURITY.md) says what helps and what
happens next. Say that it is about the Python library, and which version:
`python -c "import flawtrail; print(flawtrail.__version__)"`.

Leave out real findings, names and tokens.

We are especially interested in:

- a key that ends up in a log, an error, a file or at another address;
- signing in that can be taken over by a website or by another account on the same computer;
- a file or an answer from a server that makes the library do something else than it should.

Known and not counted: another program that runs under your own account can use the password store
as you can, and the patterns that take passwords out of commands don't find every one.

Fixes go into the newest version. Until 1.0, older ones don't get them.
