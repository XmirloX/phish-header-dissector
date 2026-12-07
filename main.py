import argparse
import os
import sys
from rich.console import Console

from src.parser import parse_eml_file
from src.forensics import run_forensics
from src.analyzer import analyze_with_ollama
from src.report import render_terminal_report

console = Console()


def main():
    parser = argparse.ArgumentParser(
        description="phish-header-dissector: Analizzatore forense deterministico + LLM locale per file .eml"
    )
    parser.add_argument(
        "eml_file",
        help="Percorso del file .eml da analizzare (es. sample_emails/phishing_test.eml)"
    )
    parser.add_argument(
        "-m", "--model",
        default="qwen2.5-coder:3b",
        help="Nome del modello Ollama locale da utilizzare (default: qwen2.5-coder:3b)"
    )

    args = parser.parse_args()

    if not os.path.isfile(args.eml_file):
        console.print(f"[bold red]Errore:[/bold red] File non trovato -> {args.eml_file}")
        sys.exit(1)

    with console.status("[bold cyan]1/3 Parsing strutturale del file .eml...[/bold cyan]"):
        parsed_data = parse_eml_file(args.eml_file)

    with console.status("[bold cyan]2/3 Esecuzione controlli forensi deterministici...[/bold cyan]"):
        forensic_report = run_forensics(parsed_data)

    with console.status(f"[bold cyan]3/3 Analisi semantica con Ollama ({args.model})...[/bold cyan]"):
        llm_verdict = analyze_with_ollama(forensic_report, model=args.model)

    render_terminal_report(forensic_report, llm_verdict)


if __name__ == "__main__":
    main()