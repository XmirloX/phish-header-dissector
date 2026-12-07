import email
from email import policy
from email.utils import parseaddr
from typing import Dict, Any, List


def parse_eml_file(file_path: str) -> Dict[str, Any]:
    """
    Legge un file .eml e ne estrae in modo deterministico gli header principali,
    la catena dei server Received, i corpi testuali/HTML e gli eventuali allegati.
    """
    with open(file_path, "rb") as f:
        # policy.default decodifica automaticamente header MIME e charset
        msg = email.message_from_binary_file(f, policy=policy.default)

    # Estrazione e pulizia degli indirizzi (separa nome visualizzato da indirizzo email reale)
    from_name, from_addr = parseaddr(msg.get("From", ""))
    _, return_path = parseaddr(msg.get("Return-Path", ""))
    _, reply_to = parseaddr(msg.get("Reply-To", ""))
    _, to_addr = parseaddr(msg.get("To", ""))

    # Gli header Received sono inseriti dall'alto verso il basso (dal piu' recente al piu' vecchio).
    # Li invertiamo per leggerli in ordine cronologico: dall'origine fino al server di destinazione.
    raw_received: List[str] = msg.get_all("Received", [])
    chronological_received = list(reversed(raw_received))

    # Estrazione di Authentication-Results (possono essercene piu' di uno)
    auth_results: List[str] = msg.get_all("Authentication-Results", [])

    text_body = ""
    html_body = ""
    attachments: List[Dict[str, str]] = []

    # Attraversamento della struttura MIME dell'email
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))

            # Se e' un allegato, salviamo solo nome e tipo senza eseguirlo
            if "attachment" in content_disposition:
                filename = part.get_filename() or "unknown_attachment"
                attachments.append({
                    "filename": filename,
                    "content_type": content_type
                })
                continue

            if content_type == "text/plain" and not text_body:
                text_body = part.get_content()
            elif content_type == "text/html" and not html_body:
                html_body = part.get_content()
    else:
        # Email non-multipart (solo testo o solo HTML)
        content_type = msg.get_content_type()
        if content_type == "text/plain":
            text_body = msg.get_content()
        elif content_type == "text/html":
            html_body = msg.get_content()

    return {
        "headers": {
            "subject": msg.get("Subject", ""),
            "date": msg.get("Date", ""),
            "from_display_name": from_name,
            "from_address": from_addr.lower(),
            "return_path": return_path.lower(),
            "reply_to": reply_to.lower(),
            "to_address": to_addr.lower(),
            "message_id": msg.get("Message-ID", ""),
            "x_mailer": msg.get("X-Mailer", "")
        },
        "received_chain": chronological_received,
        "authentication_results": auth_results,
        "attachments": attachments,
        "body": {
            "text": text_body.strip(),
            "html": html_body.strip()
        }
    }