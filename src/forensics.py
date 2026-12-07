import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from typing import Dict, Any, List


def _get_domain(email_address: str) -> str:
    """Estrae il dominio da un indirizzo email (es. user@paypal.com -> paypal.com)."""
    if "@" in email_address:
        return email_address.split("@")[-1].strip().lower()
    return ""


def check_identity_mismatch(headers: Dict[str, str]) -> List[Dict[str, str]]:
    """
    Confronta From, Return-Path e Reply-To per rilevare spoofing o deviazioni delle risposte.
    """
    flags = []
    from_domain = _get_domain(headers.get("from_address", ""))
    return_domain = _get_domain(headers.get("return_path", ""))
    reply_domain = _get_domain(headers.get("reply_to", ""))

    # 1. Controllo Return-Path vs From
    if from_domain and return_domain and from_domain != return_domain:
        flags.append({
            "category": "Identity Spoofing",
            "severity": "HIGH",
            "evidence": f"Mismatch tra dominio From ({from_domain}) e Return-Path ({return_domain})."
        })

    # 2. Controllo Reply-To vs From
    if from_domain and reply_domain and from_domain != reply_domain:
        flags.append({
            "category": "Reply-To Hijacking",
            "severity": "HIGH",
            "evidence": f"Le risposte vengono dirottate su un dominio diverso ({reply_domain}) rispetto al mittente ({from_domain})."
        })

    return flags


def check_authentication_headers(auth_results: List[str]) -> List[Dict[str, str]]:
    """
    Analizza gli header Authentication-Results per verificare lo stato di SPF, DKIM e DMARC.
    """
    flags = []
    if not auth_results:
        flags.append({
            "category": "Missing Authentication",
            "severity": "MEDIUM",
            "evidence": "Nessun header Authentication-Results presente nel messaggio."
        })
        return flags

    combined_auth = " ".join(auth_results).lower()

    # Regex deterministiche per isolare i risultati dei tre protocolli
    spf_match = re.search(r"spf=(pass|fail|softfail|neutral|none|temperror|permerror)", combined_auth)
    dkim_match = re.search(r"dkim=(pass|fail|neutral|none|temperror|permerror)", combined_auth)
    dmarc_match = re.search(r"dmarc=(pass|fail|bestguesspass|none)", combined_auth)

    spf_status = spf_match.group(1) if spf_match else "missing"
    dkim_status = dkim_match.group(1) if dkim_match else "missing"
    dmarc_status = dmarc_match.group(1) if dmarc_match else "missing"

    if spf_status in ["fail", "softfail", "none"]:
        flags.append({
            "category": "SPF Failure",
            "severity": "HIGH" if spf_status == "fail" else "MEDIUM",
            "evidence": f"Controllo SPF non superato (stato: {spf_status}). Server non autorizzato a inviare per questo dominio."
        })

    if dkim_status in ["fail", "none"]:
        flags.append({
            "category": "DKIM Failure",
            "severity": "MEDIUM",
            "evidence": f"Firma crittografica DKIM assente o non valida (stato: {dkim_status})."
        })

    if dmarc_status in ["fail", "none"]:
        flags.append({
            "category": "DMARC Failure",
            "severity": "HIGH" if dmarc_status == "fail" else "MEDIUM",
            "evidence": f"Allineamento DMARC fallito (stato: {dmarc_status})."
        })

    return flags


def analyze_links_and_html(html_body: str, text_body: str) -> Dict[str, Any]:
    """
    Ispeziona i tag HTML <a> per scovare discrepanze tra testo visibile e link reale,
    attacchi IDN Homograph (Punycode xn--) e IP diretti negli URL.
    """
    flags = []
    extracted_urls = set()
    extracted_domains = set()

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            visible_text = tag.get_text(strip=True)

            if not href.startswith(("http://", "https://")):
                continue

            extracted_urls.add(href)
            parsed_href = urlparse(href)
            href_domain = parsed_href.netloc.lower()
            extracted_domains.add(href_domain)

            # 1. Rilevamento Punycode / IDN Homograph Attack (es. xn--pypal-4ve.com)
            if "xn--" in href_domain:
                try:
                    decoded_domain = href_domain.encode("ascii").decode("idna")
                except Exception:
                    decoded_domain = "decodifica_fallita"
                flags.append({
                    "category": "IDN Homograph / Punycode",
                    "severity": "CRITICAL",
                    "evidence": f"Rilevato dominio Punycode sospetto: '{href_domain}' (visualizzato come '{decoded_domain}')."
                })

            # 2. Rilevamento URL con indirizzo IP diretto (es. http://185.220.101.45/login)
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", href_domain):
                flags.append({
                    "category": "Raw IP URL",
                    "severity": "HIGH",
                    "evidence": f"Il link punta direttamente a un indirizzo IP invece che a un dominio: {href}"
                })

            # 3. Controllo Link Mascherato (il testo visibile sembra un URL diverso dall'href)
            if visible_text.startswith(("http://", "https://", "www.")):
                normalized_text = visible_text if visible_text.startswith("http") else f"http://{visible_text}"
                text_domain = urlparse(normalized_text).netloc.lower()
                if text_domain and href_domain and text_domain != href_domain:
                    flags.append({
                        "category": "Deceptive Link Mismatch",
                        "severity": "CRITICAL",
                        "evidence": f"Il testo mostra '{text_domain}' ma l'URL reale porta a '{href_domain}'."
                    })

    # Estrazione URL anche dal testo semplice (fallback se l'email non ha HTML)
    plain_urls = re.findall(r"https?://[^\s<>\"']+", text_body)
    for u in plain_urls:
        extracted_urls.add(u)
        extracted_domains.add(urlparse(u).netloc.lower())

    return {
        "flags": flags,
        "urls": list(extracted_urls),
        "domains": list(extracted_domains)
    }


def extract_received_ips(received_chain: List[str]) -> List[str]:
    """
    Estrae gli indirizzi IPv4 pubblici dalla catena degli header Received (escludendo IP privati RFC1918).
    """
    ips = []
    # Regex per IPv4 standard
    ip_pattern = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
    for hop in received_chain:
        found = ip_pattern.findall(hop)
        for ip in found:
            # Filtro rapido per escludere reti private classiche (10.x, 192.168.x, 127.x)
            if not ip.startswith(("10.", "192.168.", "127.")):
                if ip not in ips:
                    ips.append(ip)
    return ips


def run_forensics(parsed_email: Dict[str, Any]) -> Dict[str, Any]:
    """
    Orchestratore principale dell'analisi deterministica.
    Restituisce un report oggettivo pronto per essere consumato dall'LLM e dal terminale.
    """
    headers = parsed_email["headers"]
    auth_results = parsed_email["authentication_results"]
    body = parsed_email["body"]

    all_flags = []
    all_flags.extend(check_identity_mismatch(headers))
    all_flags.extend(check_authentication_headers(auth_results))

    link_analysis = analyze_links_and_html(body["html"], body["text"])
    all_flags.extend(link_analysis["flags"])

    public_ips = extract_received_ips(parsed_email["received_chain"])

    # Pulizia del testo da passare all'LLM (preferiamo il text/plain, altrimenti strippiamo l'HTML)
    clean_text = body["text"]
    if not clean_text and body["html"]:
        clean_text = BeautifulSoup(body["html"], "html.parser").get_text(separator=" ", strip=True)

    return {
        "subject": headers["subject"],
        "from": f"{headers['from_display_name']} <{headers['from_address']}>",
        "return_path": headers["return_path"],
        "reply_to": headers["reply_to"],
        "red_flags": all_flags,
        "iocs": {
            "public_ips": public_ips,
            "domains": link_analysis["domains"],
            "urls": link_analysis["urls"],
            "attachments": parsed_email["attachments"]
        },
        "clean_body_preview": clean_text[:2000]  # Tronchiamo a 2000 caratteri per ottimizzare la context window
    }