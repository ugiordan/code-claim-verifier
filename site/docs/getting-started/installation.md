# Installation

## From source

CCV is not published on PyPI. Install it from the repository with an editable
install so the `ccv` CLI and imports track your checkout:

```bash
git clone https://github.com/ugiordan/code-claim-verifier.git
cd code-claim-verifier
pip install -e .
```

## LLM provider extras

CCV supports Anthropic and OpenAI as extraction backends. Install the one you
plan to use as an extras selector on the same editable install:

=== "Anthropic"

    ```bash
    pip install -e ".[anthropic]"
    ```

    Requires `ANTHROPIC_API_KEY` in your environment.

=== "OpenAI"

    ```bash
    pip install -e ".[openai]"
    ```

    Requires `OPENAI_API_KEY` in your environment.

=== "Both"

    ```bash
    pip install -e ".[anthropic,openai]"
    ```

## Test dependencies

```bash
pip install -e ".[test]"
```

With a provider and tests:

```bash
pip install -e ".[anthropic,test]"
```

## Requirements

- Python 3.9+
- `grep` available on your `PATH` (ships with macOS and Linux, use Git Bash or WSL on Windows)

No other system dependencies. Most verification uses `grep` and local file reads. `CVE_AFFECTS_VERSION` also queries the OSV API unless its advisory response is supplied from a pinned cache. LLM extraction makes the configured provider call.

## Verify the installation

```bash
ccv list-types
```

This prints the JSON schemas for all 17 built-in claim types. If it works, you're good to go.
