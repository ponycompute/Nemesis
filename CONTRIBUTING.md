# Contributing to Nemesis

Thanks for helping out. By taking part you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

Nemesis is for **authorized** testing only, and its safety controls are the
point of the project. Pull requests will not be accepted if they:

- add a way to bypass the scope gate, the Rules of Engagement, the intensity
  gate or the egress firewall;
- add exploit payloads, malware or detection-evasion tooling;
- include data from real targets. Use `example.com` and documentation ranges
  such as `203.0.113.0/24`.

A vulnerability in Nemesis itself goes through [SECURITY.md](SECURITY.md), not a
public issue.

## Development setup

```bash
git clone https://github.com/ponycompute/Nemesis
cd Nemesis
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,mcp]"
```

## Checks

CI runs these on every pull request, and all of them must pass before a merge.

| CI job | Run it locally |
|--------|----------------|
| `test (3.10)`, `test (3.12)` | `ruff check .` and `pytest -q` |
| `sandbox` | `docker compose -f docker/docker-compose.yml build` then `NEMESIS_DOCKER_TESTS=1 pytest -q tests/integration` |
| `tui` | In `tui/`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `NEMESIS_BIN=nemesis cargo test -- --include-ignored` |

The offline tests need no API keys and no Docker.

## Adding a tool to the catalog

Tools are data in [`src/nemesis/tools/catalog.yaml`](src/nemesis/tools/catalog.yaml);
the header of that file documents every field. Give each tool an honest
`intensity`, set `requires_exploitation` for anything that acts on a
vulnerability, and add a test in `tests/test_catalog.py`. If the tool is not in
the sandbox image yet, add it to `docker/sandbox.Dockerfile`.

## Pull requests

1. For a larger change, open an issue first so we can agree on the direction.
2. Branch from `main` and keep the change focused.
3. Title it in [Conventional Commits](https://www.conventionalcommits.org/)
   style (`feat(roe): ...`, `fix(sandbox): ...`). PRs are squash merged, so the
   title becomes the commit message.
4. Add or update tests and docs, and note user-visible changes in
   [CHANGELOG.md](CHANGELOG.md).

Contributions are licensed under [Apache-2.0](LICENSE).
