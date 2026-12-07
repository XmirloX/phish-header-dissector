# phish-header-dissector

Un analizzatore forense deterministico per email e rilevatore di social engineering assistito da LLM locale, progettato per il triage SOC Tier 1/2.

`phish-header-dissector` analizza file `.eml` grezzi per estrarre metadati di routing, header di autenticazione e URL offuscati tramite logica Python deterministica, per poi sfruttare un modello linguistico locale tramite **Ollama** al fine di correlare le anomalie tecniche con le leve psicologiche di manipolazione.

---

## Architettura e Guardrail 

I modelli linguistici locali di piccole dimensioni (3B–8B parametri) faticano a effettuare il parsing grezzo della struttura MIME, i confronti esatti tra stringhe e la decodifica Punycode, generando spesso falsi positivi o allucinazioni. Per garantire affidabilità operativa, questo strumento impone una netta separazione delle responsabilità:

1. **Layer di Estrazione Deterministica (`src/parser.py` & `src/forensics.py`)**:
   - **Allineamento Identità**: Incrocia i domini di `From`, `Return-Path` e `Reply-To` per individuare spoofing dell'envelope e dirottamento delle risposte.
   - **Ricostruzione del Routing**: Inverte gli header `Received` in ordine cronologico (dall'origine alla destinazione) e isola gli hop IPv4 pubblici, filtrando gli indirizzi privati RFC1918.
   - **Audit di Autenticazione**: Analizza `Authentication-Results` tramite regex deterministiche per verificare lo stato di `SPF`, `DKIM` e `DMARC` (`pass`, `fail`, `softfail`, `none`).
   - **Analisi Forense Link e DOM**: Ispeziona i tag HTML `<a>` tramite BeautifulSoup per rilevare link mascherati (discrepanza tra URL visibile e `href` reale), URL che puntano a IP diretti e attacchi **IDN Homograph / Punycode (`xn--`)**.

2. **Layer Semantico e Comportamentale (`src/analyzer.py`)**:
   - Riceve **esclusivamente** il report forense JSON già verificato e un'anteprima testuale ripulita del corpo del messaggio.
   - Viene eseguito interamente in locale tramite Ollama (`http://localhost:11434`) con parametro `"format": "json"` e `temperature: 0.1` per produrre un verdetto SOC strutturato senza che alcun dato sensibile lasci la macchina host.

---

## Struttura del Progetto

```text
phish-header-dissector/
├── sample_emails/
│   ├── phishing_test.eml       # Campione sintetico malevolo (SPF/DMARC fail, Punycode, Spoofing)
│   └── legitimate_test.eml     # Campione pulito di baseline per testare i falsi positivi
├── src/
│   ├── __init__.py
│   ├── parser.py               # Decodifica MIME ed estrazione cronologica degli header
│   ├── forensics.py            # Motore di regole deterministiche ed estrattore di IoC
│   ├── analyzer.py             # Client REST per Ollama con schema JSON strutturato
│   └── report.py               # Rendering dashboard su terminale tramite Rich
├── main.py                     # Entrypoint CLI
├── requirements.txt
└── README.md