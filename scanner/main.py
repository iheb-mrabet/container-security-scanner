import typer
from rich.console import Console
from scanner.checks import scan_dockerfile
from scanner.image_scanner import scan_image
from scanner.container_scanner import scan_container
from scanner.report import build_report, save_json_report, save_html_report

app = typer.Typer()
console = Console()


def display_results(target, results, json_output, html_output):
    report = build_report(target, results)

    if not results:
        console.print("[bold green]No issues found.[/bold green]")
    else:
        console.print("\n[bold red]Findings:[/bold red]")
        for finding in results:
            console.print(f"- [{finding['severity']}] {finding['title']}")
            console.print(f"  {finding['description']}")
            console.print(f"  Recommendation: {finding['recommendation']}\n")

    console.print(f"[bold yellow]Risk Score:[/bold yellow] {report['risk_score']}/100")

    if json_output:
        save_json_report(report, json_output)
        console.print(f"[bold green]JSON report saved to {json_output}[/bold green]")

    if html_output:
        save_html_report(report, html_output)
        console.print(f"[bold green]HTML report saved to {html_output}[/bold green]")


@app.command()
def scan(
    file: str = typer.Argument(...),
    json_output: str = typer.Option(None, "--json", help="Save report as JSON file"),
    html_output: str = typer.Option(None, "--html", help="Save report as HTML file")
):
    console.print(f"[bold cyan]Scanning Dockerfile:[/bold cyan] {file}")
    results = scan_dockerfile(file)
    display_results(file, results, json_output, html_output)


@app.command()
def image(
    name: str = typer.Argument(...),
    json_output: str = typer.Option(None, "--json", help="Save report as JSON file"),
    html_output: str = typer.Option(None, "--html", help="Save report as HTML file")
):
    console.print(f"[bold cyan]Scanning Docker image:[/bold cyan] {name}")
    results = scan_image(name)
    display_results(name, results, json_output, html_output)


@app.command()
def container(
    name: str = typer.Argument(...),
    json_output: str = typer.Option(None, "--json", help="Save report as JSON file"),
    html_output: str = typer.Option(None, "--html", help="Save report as HTML file")
):
    console.print(f"[bold cyan]Scanning running container:[/bold cyan] {name}")
    results = scan_container(name)
    display_results(name, results, json_output, html_output)


@app.callback()
def main():
    """
    Container Security Scanner CLI.
    """
    pass


if __name__ == "__main__":
    app()
