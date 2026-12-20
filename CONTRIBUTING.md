# Contributing

Thanks for helping improve lootserve. A few ground rules keep it small and dependable:

- **One file, standard library only.** `lootserve.py` must stay a single script with no third-party runtime dependencies.
- **Python 3.9+.** Avoid syntax or stdlib features newer than that.
- **Keep it simple.** New options need a clear lab/CTF use case.

## Development

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt

ruff check .            # lint
ruff format .           # format
pytest --cov=lootserve --cov-report=term-missing
```

The tests use an in-memory connection, so they open no sockets and need no network.

## Pull requests

- Add or update tests for any behavior change.
- Add a line to `CHANGELOG.md`.
- CI must pass (Ruff, plus tests on Python 3.9–3.14 and Windows).

Security issues: please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
