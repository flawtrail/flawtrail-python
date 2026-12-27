# Contributing

Thank you for helping. Found a security hole? Please follow [SECURITY.md](SECURITY.md) instead of
opening an issue. For something new, open an issue first, so nobody builds what doesn't fit.

## Get it running

```sh
python -m venv .venv
.venv/bin/pip install -e . --group dev     # Windows: .venv\Scripts\pip
```

That needs pip 25.1 or newer: `python -m pip install --upgrade pip`.

## Check your change

```sh
python scripts/make_sync.py    # after a change in src/flawtrail/_async
ruff format . && ruff check .
mypy
pytest
```

The tests need no Flawtrail: `tests/fake.py` is a small one that only this computer reaches.

## How it fits together

- `src/flawtrail/_async` is written by hand. `src/flawtrail/_sync` is made from it by leaving out
  `async` and `await`, so never change it there. What really differs is in `_run_async.py` and
  `_run_sync.py`. A test says when the two aren't the same.
- `openapi.json` is a copy of `/api/v1/openapi.json`. Put a newer one there, and
  `tests/test_covers_the_api.py` says which calls and fields are missing.
- `_secrets.py` has the same patterns, in the same order, as `packages/core/src/secrets.ts` in
  Flawtrail, and the tests have the same cases. Change them there first.
- Write to the reader in plain, short English. An error says what went wrong and what to do.

## A new version

1. Set `VERSION` in `src/flawtrail/_address.py`, and move what is under *Unreleased* in
   CHANGELOG.md to it.
2. When that is on `main`, tag it: `v0.1.0` for version 0.1.0.

The workflow *Release* checks everything and publishes to PyPI. Before the first time, whoever owns
the project does this once:

1. On PyPI, under *Your projects, Publishing*, add a pending publisher: project `flawtrail`, owner
   `flawtrail`, repository `flawtrail-python`, workflow `release.yml`, environment `pypi`.
2. On GitHub, under *Settings, Environments*, make `pypi`. Let only tags `v*` use it. When
   more people can push here, also require somebody's approval.
3. Under *Settings, Secrets and variables, Actions, Variables*, set `PYPI_READY` to `true`. Until
   then a tag builds the package and publishes nothing.
4. Once it is on PyPI, change how to install it in README.md: `pip install "flawtrail[sign-in]"`, and
   `pip install flawtrail` in the pipeline.
