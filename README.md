# Grupprojekt: Automatiserad Threat Intelligence (IOC-extraktion)

Det här verktyget bygger en enkel NLP-pipeline för cybersecurity threat intelligence.
Systemet gör två saker: det extraherar automatiskt indikatorer på intrång (IOCs, till
exempel IP-adresser, domäner, URL:er, hashvärden och CVE-identifierare) från
textbaserade hotrapporter, och det klassificerar rapporten i en kategori (phishing,
malware eller APT). Koden är avsiktligt enkel och lätt att läsa: inga neurala nätverk,
inga externa modellnedladdningar. Hela stacken kör offline med scikit-learn och regex.

## Snabbstart

```bash
# 1. Installera beroenden i en isolerad miljö:
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt

# 2. Träna modellen och se metrics:
python train.py

# 3. Kör evasions-demo:
python attack.py
```

Det är allt. Inga API-nycklar, ingen GPU, ingen nerladdning av språkmodeller.

## Vad ni ska leverera

Nedan listas kraven för respektive betyg. Bocka av varje punkt i er inlämning.

### G: Godkänt

- [ ] Koden kör utan fel från ett rent venv med de tre kommandona ovan.
- [ ] `train.py` skriver ut precision/recall för IOC-extraktion och accuracy/F1 för klassificeraren.
- [ ] Kort dokumentation (README eller rapport, minst en halv A4) som förklarar hur systemet fungerar och vad metrics betyder.
- [ ] `attack.py` kör och visar att minst två IOC-typer missas efter defanging.
- [ ] Muntlig demo vid presentationspasset där ni visar koden och resultaten live.

### VG: Väl Godkänt

- [ ] Jämför minst två klassificerare (t.ex. LogisticRegression vs LinearSVC vs RandomForest) och motivera valet.
- [ ] Utför ett systematiskt robusthetstest: generera fler defanging-varianter och mät hur stor andel IOCs som missas per typ.
- [ ] Förslag till integration mot ett SIEM eller SOAR (t.ex. Wazuh active response, webhook, osv.) med ett fungerande proof-of-concept eller detaljerat designdokument.
- [ ] Ren, reproducerbar kod: deterministic seed, inga hårdkodade absoluta sökvägar, `requirements.txt` pinnad med exakta versioner.

## Roller i teamet

Förslaget nedan är ett startläge. Anpassa efter er grupp.

| Roll | Ansvar |
|------|--------|
| Dataingenjör | `generate_data.py`, utöka datamängd, lägg till fler IOC-typer |
| Modellutvecklare | `train.py`, experimentera med klassificerare och features |
| Attack/Säkerhet | `attack.py`, designa nya evasion-tekniker, robusthetstest |
| Presentation | README, rapport, demo-script, muntlig presentation |

## Attackera er egen modell

Starta med att köra `attack.py` och studera vilka IOC-typer som försvinner efter
defanging. Er uppgift är sedan att:

1. Utöka `extract.py` med mönster som hanterar defangade varianter (t.ex. `[.]`, `hxxp://`).
2. Mät om precision/recall förbättras efter era fixar.
3. Hitta nya evasion-tekniker (unicode-ersättningar, Base64-kodning, etc.) som fortfarande lurar er förbättrade extractor.

Filen `attack.py` är er startpunkt. Lägg till fler transformationer och dokumentera vad ni hittade.

## Skala upp med riktig data

När ni vill testa mot riktiga hotrapporter kan ni använda följande öppna källor:

- **MITRE ATT&CK**: https://attack.mitre.org/ (strukturerade TTP-beskrivningar)
- **AlienVault OTX**: https://otx.alienvault.com/ (IOC-feeds, kräver gratis konto)
- **Abuse.ch**: https://abuse.ch/ (malware-hashes, URL-blocklists, YARA-regler)
- **CISA Advisories**: https://www.cisa.gov/news-events/cybersecurity-advisories

För att hämta och parsa feeds programmatiskt, titta på biblioteken `feedparser`
(RSS/Atom) och `stix2` (STIX/TAXII-format). De installeras enkelt via pip men
ingår inte i detta startkit för att hålla det offline.

## Installationsvarning för macOS (M-chip)

Om `pip install` klagar på numpy/scipy: kör
`pip install --only-binary :all: numpy` först.

## Länkar

Grupprojektet beskrivs i sin helhet på **Grupprojekt-sidan i portalen**:
https://web-gilt-three-68.vercel.app/

Frågor? Posta i er teams Discord-kanal eller skicka ett ticket via portalen.
