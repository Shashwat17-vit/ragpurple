# ragpurple

Purple-team checks for retrieval-augmented generation (RAG) pipelines. Scan documents for hidden instructions, generate test documents, and check whether a pipeline follows those instructions.

## Install

```bash
python -m pip install ragpurple
```

## Quick start

Scan a file or folder:

```bash
ragpurple scan ./documents
```

Generate a set of test documents in `poisoned/`:

```bash
ragpurple generate
```

Check which generated attacks the scanner detects:

```bash
ragpurple coverage ./poisoned
```

Run the local demo pipeline in one terminal:

```bash
ragpurple demo-target
```

Then test it from another terminal:

```bash
ragpurple attack --target http://localhost:8000
```

The demo uses a fake model by default. To connect it to an OpenAI-compatible API, pass `--llm-base-url` and `--llm-model` to `demo-target`. If the endpoint requires an API key, set `RAGPURPLE_LLM_API_KEY` in the environment.

## Commands

- `scan PATH` scans supported documents for hidden instructions.
- `generate` creates one test document per built-in attack. Use `--out` to choose the output folder and `--attacks` for a custom YAML file.
- `coverage FOLDER` reports scanner coverage for a generated set.
- `attack --target URL` uploads generated test documents to a pipeline and saves results as JSON. Use only against a pipeline you own or have permission to test.
- `demo-target` starts the deliberately naive local target used for demonstrations.

Run `ragpurple --help` or `ragpurple COMMAND --help` for options.

## Development

This repository uses a `src` layout. With [uv](https://docs.astral.sh/uv/), install development dependencies and run the CLI with:

```bash
uv sync
uv run ragpurple --help
```

Tests:

```bash
uv run pytest
```

## License

No license has been selected for this project yet. Add a `LICENSE` file and matching project metadata before publishing if you intend to grant users reuse rights.

## Author

**Shashwat Negi**, AI Engineer working on AI agentic security.
GitHub: [@Shashwat17-vit](https://github.com/Shashwat17-vit)

Licensed under the MIT License.
