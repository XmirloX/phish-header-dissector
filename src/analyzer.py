import json
import requests
from typing import Dict, Any

OLLAMA_API_URL = "http://localhost:11434/api/chat"

SYSTEM_PROMPT = """Sei un analista senior di Email Security e SOC Tier 2.
Riceverai un report forense estratto in modo deterministico da un file .eml (header, anomalie tecniche SPF/DKIM/DMARC, link mascherati, IoC) e l'anteprima del corpo del messaggio.

Il tuo compito è correlare le evidenze tecniche già trovate con il contesto semantico e psicologico del testo (Social Engineering) per emettere un verdetto operativo.
Non inventare evidenze tecniche non presenti nel JSON in ingresso.

Rispondi ESCLUSIVAMENTE con un oggetto JSON valido che rispetti esattamente questo schema:
{
  "verdict": "PHISHING | SPAM | SUSPICIOUS | LEGITIMATE",
  "confidence_score": 0,
  "technical_summary": "Spiegazione chiara e concisa delle anomalie tecniche rilevate negli header e nei link.",
  "social_engineering_tactics": [
    "Elenco delle leve psicologiche individuate nel testo (es. urgenza, paura, impersonificazione brand)"
  ],
  "recommended_action": "Azione immediata consigliata al team SOC (es. quarantena, blocco dominio/IP su firewall e proxy)."
}
"""


def analyze_with_ollama(forensic_report: Dict[str, Any], model: str = "qwen2.5-coder:3b") -> Dict[str, Any]:
    """
    Invia il report forense strutturato a Ollama in locale e restituisce
    la valutazione semantica in formato dizionario Python.
    """
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(forensic_report, ensure_ascii=False)}
        ],
        "format": "json",
        "stream": False,
        "options": {
            "temperature": 0.1  # Bassa entropia per analisi tecnica rigorosa
        }
    }

    try:
        response = requests.post(OLLAMA_API_URL, json=payload, timeout=60)
        response.raise_for_status()
        result = response.json()
        raw_content = result.get("message", {}).get("content", "{}")
        return json.loads(raw_content)

    except requests.exceptions.ConnectionError:
        return {
            "error": "Impossibile connettersi a Ollama su localhost:11434. Assicurati che il servizio sia avviato."
        }
    except requests.exceptions.Timeout:
        return {
            "error": f"Timeout durante l'inferenza con il modello '{model}'."
        }
    except json.JSONDecodeError:
        return {
            "error": "Il modello non ha restituito un JSON valido.",
            "raw_output": raw_content
        }
    except Exception as e:
        return {
            "error": f"Errore imprevisto durante l'analisi LLM: {str(e)}"
        }