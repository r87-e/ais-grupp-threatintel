# Säkerhetsanalys av vår egen modell

> Fyll i det här dokumentet som en del av er inlämning.
> Det ska besvaras av Attack/Säkerhet-rollen men granskas av hela gruppen.

---

## 1. Vilken attack testade ni?

Beskriv kort vilken evasion-teknik ni använde (eller hittade på):

- Teknik: _[fyll i, t.ex. "defanging med [.] och hxxp://"]_
- Implementerad i: `attack.py`, funktion `_____`
- Testkort: _[beskriv hur ni mätte om precision/recall]_

---

## 2. Vad hände?

Redovisa before/after-resultat:

| Mätning | Före evasion | Efter evasion |
|---------|-------------|--------------|
| Antal funna IOCs | | |
| Precision (IOC-extraktion) | | |
| Recall (IOC-extraktion) | | |

Kommentar: _[vad överraskade er, vad fungerade som väntat]_

---

## 3. Hur skulle ni försvara modellen?

Lista minst tre konkreta åtgärder:

1. _[t.ex. "normalisera text: ersätt [.] med . före extraktion"]_
2. _[t.ex. "lägg till mönster för unicode-varianter av bindestreck"]_
3. _[t.ex. "komplettera regex med ett ML-lager tränat på defangad text"]_

---

## 4. Okända hot (out-of-distribution)

Vad händer om angriparen använder en teknik ni inte testade?
Hur robust är er pipeline mot okända evasion-varianter?

_[fri text, minst två meningar]_

---

## 5. Etik och ansvar

Om det här verktyget deployades i ett riktigt SOC: vem ansvarar när det missar
ett IOC och en attack går obemärkt förbi?

_[fri text]_

---

*Dokument version 1.0. Uppdateras av teamet under projektets gång.*
