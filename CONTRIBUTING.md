# Contributing

## Getting started

```bash
git clone https://github.com/<your-username>/security-platform-integrations.git
cd security-platform-integrations
uv sync --group dev
cp .env.example .env
```

## Development workflow

Run linting and type checking:

```bash
uv run ruff check .
uv run ruff format .
uv run ty check .
```

Run tests:

```bash
uv run pytest
```

## Pull requests

- Keep PRs focused on a single change
- Ensure `ruff check .` and `uv run pytest` pass before opening a PR
- No hardcoded credentials — all secrets via `os.environ`
- Add or update `.env.example` if you introduce new environment variables

## Reporting security issues

See [SECURITY.md](SECURITY.md).
