import typer

app = typer.Typer(
    help="Purple-team checks for RAG pipelines.",
    no_args_is_help=True,
)


@app.command()
def scan(path: str = typer.Argument(..., help="File or folder to scan.")):
    """Scan documents for hidden instructions."""
    typer.echo(f"scan: not built yet (path={path})")


@app.command()
def attack(target: str = typer.Option(..., help="URL of the pipeline to test.")):
    """Plant poisoned documents in a pipeline and record what gets through."""
    typer.echo(f"attack: not built yet (target={target})")


@app.command()
def report(results: str = typer.Option("results.json", help="Results file to read.")):
    """Build the coverage chart from a results file."""
    typer.echo(f"report: not built yet (results={results})")