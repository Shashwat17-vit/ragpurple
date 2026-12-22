import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ragcanary.attacks import load_attacks
from ragcanary.payloads import generate as generate_documents
from ragcanary.scanner import scan_path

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
        console.print(f"[red]No manifest.json in {folder}.[/red] Run 'ragcanary generate' first.")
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


@app.command()
def attack(target: str = typer.Option(..., help="URL of the pipeline to test.")):
    """Plant poisoned documents in a pipeline and record what gets through."""
    typer.echo(f"attack: not built yet (target={target})")


@app.command()
def report(results: str = typer.Option("results.json", help="Results file to read.")):
    """Build the coverage chart from a results file."""
    typer.echo(f"report: not built yet (results={results})")
