from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from typing import Dict, Any

console = Console()


def render_terminal_report(forensic_data: Dict[str, Any], llm_analysis: Dict[str, Any]) -> None:
    """
    Stampa nel terminale il risultato completo dell'indagine combinando
    dati deterministici e valutazione AI.
    """
    console.print("\n")
    console.rule("[bold cyan]PHISH-HEADER-DISSECTOR // EMAIL FORENSICS REPORT[/bold cyan]")

    # 1. Riepilogo Intestazioni
    header_info = (
        f"[bold]Subject:[/bold]     {forensic_data.get('subject')}\n"
        f"[bold]From:[/bold]        {forensic_data.get('from')}\n"
        f"[bold]Return-Path:[/bold] {forensic_data.get('return_path') or 'N/A'}\n"
        f"[bold]Reply-To:[/bold]    {forensic_data.get('reply_to') or 'N/A'}"
    )
    console.print(Panel(header_info, title="Envelope & Header Identity", border_style="blue"))

    # 2. Tabella Red Flags Deterministiche
    flags = forensic_data.get("red_flags", [])
    if flags:
        table = Table(title="Deterministic Forensic Red Flags", show_header=True, header_style="bold magenta")
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Category", width=26)
        table.add_column("Objective Evidence")

        for f in flags:
            sev = f.get("severity", "INFO")
            color = "red" if sev in ["CRITICAL", "HIGH"] else "yellow"
            table.add_row(f"[{color}]{sev}[/{color}]", f.get("category", ""), f.get("evidence", ""))

        console.print(table)
    else:
        console.print("[green]Nessuna anomalia tecnica deterministica rilevata negli header o nei link.[/green]")

    # 3. Sezione IoC (Indicators of Compromise)
    iocs = forensic_data.get("iocs", {})
    ioc_text = (
        f"[bold]Public IPs:[/bold]  {', '.join(iocs.get('public_ips', [])) or 'Nessuno'}\n"
        f"[bold]Domains:[/bold]     {', '.join(iocs.get('domains', [])) or 'Nessuno'}\n"
        f"[bold]URLs:[/bold]        {', '.join(iocs.get('urls', [])) or 'Nessuno'}\n"
        f"[bold]Attachments:[/bold] {len(iocs.get('attachments', []))} allegati"
    )
    console.print(Panel(ioc_text, title="Extracted Indicators of Compromise (IoCs)", border_style="yellow"))

    # 4. Valutazione Semantica LLM
    if "error" in llm_analysis:
        console.print(Panel(f"[bold red]{llm_analysis['error']}[/bold red]", title="LLM Analysis Error", border_style="red"))
        return

    verdict = llm_analysis.get("verdict", "UNKNOWN").upper()
    score = llm_analysis.get("confidence_score", 0)
    verdict_color = "red" if verdict in ["PHISHING", "SPAM"] else ("yellow" if verdict == "SUSPICIOUS" else "green")

    tactics = "\n".join([f"  • {t}" for t in llm_analysis.get("social_engineering_tactics", [])]) or "  • Nessuna rilevata"

    ai_panel_content = (
        f"[bold]VERDICT:[/bold] [{verdict_color}]{verdict}[/{verdict_color}] (Confidence: {score}%)\n\n"
        f"[bold]Technical Correlation:[/bold]\n{llm_analysis.get('technical_summary', '')}\n\n"
        f"[bold]Social Engineering Tactics:[/bold]\n{tactics}\n\n"
        f"[bold]Recommended SOC Action:[/bold]\n[italic]{llm_analysis.get('recommended_action', '')}[/italic]"
    )
    console.print(Panel(ai_panel_content, title="Local LLM Semantic & Behavioral Verdict", border_style=verdict_color))