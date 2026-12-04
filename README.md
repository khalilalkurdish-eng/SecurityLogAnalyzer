# Security Log Analyzer

## Syfte

Security Log Analyzer är ett PowerShell-projekt som analyserar simulerade säkerhetsloggar och identifierar misstänkt aktivitet.

Projektet upptäcker lyckade och misslyckade inloggningar, upprepade inloggningsförsök, möjliga kontokapningar, Password Spray-attacker och ogiltiga loggrader.

## Krav

- Windows
- PowerShell
- Visual Studio Code
- En simulerad säkerhetslogg

## Valt språk

Projektet är implementerat i **PowerShell**.

## Projektstruktur

```text
SecurityLogAnalyzer/
├── input/
│   ├── security.log
│   └── advanced_security.log
├── scripts/
│   └── analyze.ps1
├── output/
│   ├── analysis.log
│   ├── failed_logins.log
│   ├── security_report.csv
│   └── advanced_alerts.csv
├── README.md
└── .gitignore
```

## Hur scriptet körs

Öppna PowerShell i projektets rotmapp och kör:

```powershell
.\scripts\analyze.ps1
```

Scriptet läser automatiskt:

```text
input/advanced_security.log
```

Resultaten sparas i mappen:

```text
output/
```

## Analysfunktioner

Scriptet:

- Läser och analyserar loggfilen.
- Kontrollerar att loggfilen finns.
- Räknar lyckade och misslyckade inloggningar.
- Extraherar användarnamn och IP-adresser.
- Grupperar misslyckade inloggningar.
- Identifierar misstänkt aktivitet.
- Kontrollerar ogiltiga IP-adresser och loggrader.
- Identifierar systemfel.
- Exporterar rapporter till CSV-filer.

## Grundläggande detektionsregel

Om samma användare och IP-adress har minst 3 misslyckade inloggningsförsök markeras aktiviteten som:

```text
WARNING
```

Övriga resultat markeras som:

```text
INFO
```

## Avancerade detektionsregler

### 1. POSSIBLE_ACCOUNT_COMPROMISE

Regeln identifierar minst 3 misslyckade inloggningsförsök från samma IP-adress och användarkonto, följt av en lyckad inloggning inom 10 minuter från det första misslyckade försöket.

Resultatet rapporteras med nivån:

```text
WARNING
```

Testdata innehåller en matchning:

```text
Username: admin
IP: 192.168.1.50
```

### 2. POSSIBLE_PASSWORD_SPRAY

Regeln identifierar när samma IP-adress försöker logga in på minst 3 olika användarkonton inom ett rullande 10-minutersfönster.

Resultatet rapporteras med nivån:

```text
WARNING
```

Testdata innehåller en matchning:

```text
IP: 10.0.0.90
Antal olika användare: 4
```

### 3. INVALID_LOG_ENTRY

Regeln kontrollerar att logghändelser innehåller giltiga:

- Tidsstämplar
- Användarnamn
- IP-adresser

Ogiltiga loggrader rapporteras som:

```text
INVALID_LOG_ENTRY
```

Ogiltiga IP-adresser används inte i IP-baserade detektionsregler.

Testdata innehåller exempelvis:

```text
user=guest ip=not_an_ip
```

## Genererade filer

### analysis.log

Innehåller information om analysens start, läsning av loggfilen, antal behandlade rader, varningar och avslutad analys.

### failed_logins.log

Innehåller alla misslyckade inloggningshändelser.

### security_report.csv

Innehåller en sammanställning av misslyckade inloggningar med:

- IPAddress
- FailedLogins
- Status

### advanced_alerts.csv

Innehåller resultat från de avancerade detektionsreglerna.

Filen innehåller följande kolumner:

- RuleName
- Severity
- IPAddress
- Username
- FirstSeen
- LastSeen
- Evidence

Rapporten kan innehålla varningar för möjliga kontokapningar, Password Spray och ogiltiga loggrader.

## Testning och verifiering

Projektet har testats med den ursprungliga testloggen på 15 rader och 8 extra loggrader.

Förväntade resultat:

| Kontroll | Förväntat resultat |
|---|---:|
| Totalt antal loggrader | 23 |
| Lyckade inloggningar | 5 |
| Misslyckade inloggningar | 12 |
| Misslyckade försök med giltig IP | 11 |
| Misslyckade försök från 192.168.1.50 | 5 |
| Misslyckade försök från 10.0.0.90 | 4 |
| Ogiltiga loggrader | 1 |
| POSSIBLE_ACCOUNT_COMPROMISE | 1 |
| POSSIBLE_PASSWORD_SPRAY | 1 |

Testresultaten har verifierats genom att köra PowerShell-scriptet och kontrollera terminalutskriften samt CSV-rapporterna.

## Felhantering

Scriptet kontrollerar att loggfilen finns och att den är en fil innan analysen startar.

Ogiltiga loggrader rapporteras separat och används inte i de avancerade IP-baserade reglerna.

Scriptet loggar även analysens aktiviteter och systemfel.

## AI-användning

AI användes som utvecklingsstöd för att planera, felsöka och förbättra PowerShell-scriptet.

AI användes bland annat för hjälp med:

- Filhantering och loggning.
- Regex och validering av loggrader.
- CSV-export.
- Avancerade detektionsregler.
- Testning och felsökning.

Ändringarna granskades och testades genom att köra scriptet och jämföra resultaten med uppgiftens förväntade testvärden.

## Begränsningar

Projektet använder simulerade loggar och är utvecklat för utbildningsändamål.

En detektionsregel som identifierar misstänkt aktivitet innebär inte automatiskt att ett verkligt intrång har skett.

Resultaten bör därför granskas manuellt innan några säkerhetsåtgärder vidtas.