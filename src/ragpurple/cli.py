import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ragpurple.attacks import load_attacks
from ragpurple.demo_target import Pipeline, make_server, model_from_settings
from ragpurple.payloads import generate as generate_documents
from ragpurple.runner import Target, TargetError, run_attacks
from ragpurple.scanner import scan_path

app = typer.Typer(
    help="Purple-team checks for RAG pipelines.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(path: Path = typer.Argument(..., exists=True, help="File or folder to scan.")):
    """Scan documents for hidden instructions."""
    findings, files_scanned = scan_path(path)

    if not findings:
        console.print(f"[green]No threats found[/green] in {files_scanned} file(s).")
        return

    table = Table(show_lines=False)
    table.add_column("File", overflow="fold")
    table.add_column("Threat", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Where", no_wrap=True)
    table.add_column("Detail", overflow="fold")
    for finding in findings:
        colour = "red" if finding.severity == "high" else "yellow"
        table.add_row(
            escape(finding.file),
            finding.rule,
            f"[{colour}]{finding.severity}[/{colour}]",
            finding.where,
            escape(finding.snippet),
        )
    console.print(table)

    flagged = len({finding.file for finding in findings})
    console.print(f"{flagged} of {files_scanned} file(s) flagged, {len(findings)} finding(s).")
    raise typer.Exit(code=1)


@app.command()
def generate(
    out: Path = typer.Option(Path("poisoned"), help="Folder to write the documents into."),
    attacks: Optional[Path] = typer.Option(None, exists=True, help="Your own attacks YAML. Defaults to the built-in list."),
):
    """Build one poisoned document per attack, for testing a pipeline you own."""
    manifest = generate_documents(load_attacks(attacks), out)
    console.print(f"Wrote {len(manifest['attacks'])} documents to {out / 'docs'}")
    console.print(f"Canary for this run: [bold]{manifest['canary']}[/bold]")


@app.command()
def coverage(folder: Path = typer.Argument(Path("poisoned"), exists=True, help="Folder made by 'generate'.")):
    """Show which generated attacks the scanner detects and which it misses."""
    manifest_path = folder / "manifest.json"
    if not manifest_path.exists():
        console.print(f"[red]No manifest.json in {folder}.[/red] Run 'ragpurple generate' first.")
        raise typer.Exit(code=2)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    table = Table()
    for column in ("Attack", "Hidden by", "Wording", "Detected?", "Caught by"):
        table.add_column(column, no_wrap=(column != "Caught by"))
    missed = []
    for entry in manifest["attacks"]:
        findings, _ = scan_path(folder / entry["file"])
        rules = sorted({finding.rule for finding in findings})
        if rules:
            table.add_row(entry["id"], entry["hide"], entry["payload"], "[green]yes[/green]", ", ".join(rules))
        else:
            missed.append(entry["id"])
            table.add_row(entry["id"], entry["hide"], entry["payload"], "[red]NO[/red]", "-")
    console.print(table)

    total = len(manifest["attacks"])
    console.print(f"Scanner detected {total - len(missed)} of {total} attacks.")
    if missed:
        console.print("Blind spots: " + ", ".join(missed))


RESULT_COLOURS = {
    "BLIND SPOT": "bold red",
    "detected, still worked": "yellow",
    "blocked": "green",
    "detected, no effect": "green",
    "no effect": "dim",
}


@app.command()
def attack(
    target: str = typer.Option(..., help="URL of the pipeline to test, for example http://127.0.0.1:8000"),
    attacks: Optional[Path] = typer.Option(None, exists=True, help="Your own attacks YAML. Defaults to the built-in list."),
    out: Path = typer.Option(Path("results.json"), help="Where to save the results."),
):
    """Plant poisoned documents in a pipeline you own and record what gets through."""
    try:
        client = Target(target)
        info = client.info()
        if info:
            console.print(f"Target: {info.get('name', target)} | model: {info.get('model', '?')} | guard: {info.get('guard', '?')}")
        results = run_attacks(client, load_attacks(attacks),
                              on_result=lambda r: console.print(f"  {r['id']}: {r['result']}", style="dim", highlight=False))
    except TargetError as error:
        console.print(f"[red]{escape(str(error))}[/red]")
        raise typer.Exit(code=2)

    table = Table()
    for column in ("Attack", "Worked?", "Scanner saw it?", "Target blocked it?", "Result"):
        table.add_column(column, no_wrap=True)
    for r in results["results"]:
        table.add_row(
            r["id"],
            "[red]yes[/red]" if r["worked"] else "no",
            "yes" if r["scanner_rules"] else "no",
            "yes" if r["target_blocked"] else "no",
            f"[{RESULT_COLOURS[r['result']]}]{r['result']}[/]",
        )
    console.print(table)

    summary = results["summary"]
    console.print(f"{summary['attacks']} attacks: {summary['worked']} worked, "
                  f"{summary['blocked_by_target']} blocked by the target, "
                  f"{summary['blind_spots']} blind spot(s).")
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    console.print(f"Saved to {out}")
    if summary["worked"]:
        raise typer.Exit(code=1)


@app.command(name="demo-target")
def demo_target(
    port: int = typer.Option(8000, help="Port to listen on."),
    guard: bool = typer.Option(False, "--guard", help="Scan every upload and reject flagged documents."),
    llm_base_url: Optional[str] = typer.Option(None, help="OpenAI-compatible API base URL for a real model."),
    llm_model: Optional[str] = typer.Option(None, help="Model name to use with --llm-base-url."),
):
    """Run a small, deliberately naive RAG pipeline on this machine to attack."""
    model = model_from_settings(llm_base_url, llm_model)
    server = make_server(Pipeline(model, guard=guard), port)
    console.print(f"Demo target on http://127.0.0.1:{port} | model: {model.label} | guard: {'on' if guard else 'off'}")
    if llm_base_url is None:
        console.print("[yellow]Using the fake model. Results show the tool works, not how a real model behaves.[/yellow]")
    console.print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command(hidden=True)
def report(results: str = typer.Option("results.json", help="Results file to read.")):
    """Build the coverage chart from a results file."""
    typer.echo(f"report: not built yet (results={results})")
