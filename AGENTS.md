# AGENTS.md: dev-process-tools

Process checks enforcing the software-development-guidelines enforcement map. Lite tier. Owner: process owner.

## Commands

```sh
python -m pip install --require-hashes -r requirements-dev.txt
export PYTHONPATH=src
python -m ruff format --check src tests && python -m ruff check --ignore-noqa src tests
python -m mypy --config-file mypy.ini src tests
python -m unittest discover -s tests -t .
python -m dev_process_tools suppressions . && python -m dev_process_tools links .
```

## Rules

- Code follows vtpl1/coding-guidelines v0.3.0 (Python file and common rules). Never edit `ruff-baseline.toml` or `mypy.ini`; never add an inline suppression. An exception is a `lint-suppressions.yaml` entry added by the owner.
- **No AI attribution** in commits, PR text, tags, code or documents. Commit as the configured owner identity.
- Standard library only. A new dependency needs the owner's approval and a hashed pin.
- Each check names its rule ID (`PRC-nn` or `GEN-n`) and returns findings; only `main()` writes output.
- A new or stricter check is a MINOR version: update `pyproject.toml`, `__init__.py`, README and CHANGELOG together.
- Tests use `unittest` and the `GitFixture`; they must pass on Linux and Windows.
- Critical area CA-10 (CI and enforcement configuration): `.github/`, `ruff.toml`, `lint-suppressions.yaml` need a second human.
