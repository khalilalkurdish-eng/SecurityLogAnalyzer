# Security Log Analyzer

## Syfte

Security Log Analyzer är ett PowerShell-script som analyserar en simulerad säkerhetslogg och identifierar lyckade och misslyckade inloggningsförsök. Scriptet räknar misslyckade inloggningar per IP-adress och markerar misstänkt aktivitet.

## Krav

- Windows
- PowerShell
- Visual Studio Code
- En simulerad `security.log`

## Valt språk

Projektet är implementerat i **PowerShell**.

## Projektstruktur

```text
SecurityLogAnalyzer/
├── input/
│   └── security.log
├── scripts/
│   └── analyze.ps1
├── output/
│   ├── analysis.log
│   ├── failed_logins.log
│   └── security_report.csv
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
input/security.log
```

och skapar rapportfiler i:

```text
output/
```

## Analysfunktioner

Scriptet:

- läser loggfilen
- kontrollerar att loggfilen finns
- räknar lyckade inloggningar
- räknar misslyckade inloggningar
- extraherar användare och IP-adresser från misslyckade inloggningar
- grupperar misslyckade försök per användare och IP
- sorterar resultatet efter antal misslyckade försök
- identifierar misstänkt aktivitet

## Detektionsregel

Om samma användare och IP-adress har **3 eller fler misslyckade inloggningsförsök** markeras aktiviteten som:

```text
WARNING
```

Övriga resultat markeras som:

```text
INFO
```

I testdatan får:

```text
admin, 192.168.1.50
```

5 misslyckade försök och markeras därför som `WARNING`.

## Genererade filer

### analysis.log

Innehåller information om scriptets körning, till exempel start, läsning av loggfil, antal behandlade rader, varningar och slutförd analys.

### failed_logins.log

Innehåller de misslyckade inloggningshändelserna från loggfilen.

### security_report.csv

Innehåller en sammanställning med:

- IPAddress
- FailedLogins
- Status

Exempel:

```text
IPAddress,FailedLogins,Status
192.168.1.50,5,WARNING
192.168.1.60,1,INFO
10.0.0.25,1,INFO
```

## Felhantering

Scriptet kontrollerar att `security.log` finns innan analysen startar. Om filen saknas visas ett tydligt felmeddelande och scriptet avslutas.

Scriptet använder även loggning för att visa vad som händer under körningen.

## Testning

Projektet har testats med:

- korrekt `security.log`
- saknad/omdöpt loggfil
- upprepade körningar
- kontroll av antal lyckade och misslyckade inloggningar
- kontroll av CSV-resultatet
- kontroll av misstänkt aktivitet

Förväntat grundresultat är:

- 15 loggrader
- 4 lyckade inloggningar
- 7 misslyckade inloggningar
- `192.168.1.50` med 5 misslyckade försök och status `WARNING`

## Begränsningar

Projektet använder en simulerad loggfil och är utvecklat för uppgiften. Det är inte en fullständig säkerhetslösning.

Ett relevant loggmönster, till exempel flera misslyckade inloggningar, betyder inte automatiskt att ett intrång har skett.

## AI-användning

AI användes som utvecklingsstöd för att planera, felsöka och förbättra PowerShell-scriptet. AI användes bland annat för hjälp med filhantering, regex, loggning, CSV-export och felhantering.

Alla ändringar testades genom att köra scriptet och kontrollera att resultatet stämde med testdatan.