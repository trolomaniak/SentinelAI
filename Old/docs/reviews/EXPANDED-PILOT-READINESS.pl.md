# Gotowość SentinelAI do rozszerzonego pilota

Diagnoza na 10 grudnia 2026 r. Punktem odniesienia dla zweryfikowanego `main` sprzed etapu 18 jest `ac541acfb211e6cfe9073e7f8b3bc87e6ec68b73`. Dokument zachowuje ustalenia wcześniejszego przeglądu jako historię decyzji. Odbiór wdrożenia wymaga dowodów dla dokładnego wydania, które otrzyma klient. [Poprzednia diagnoza](MVP-2026-11-15.pl.md)

## Decyzja dla właściciela

| Obszar | Stan | Dowód lub brakująca próba |
| --- | --- | --- |
| Pierwszy kontakt | Materiały przygotowane | Właściciel może zaproponować rozmowę i pokaz po uzgodnieniu kontaktu. Szablony i materiały PL/EN są gotowe do uzupełnienia danymi firmy. [Kontakt PL](../pilot/PILOT-OUTREACH.pl.md) · [Kontakt EN](../pilot/PILOT-OUTREACH.en.md) |
| Demo | Scenariusze przygotowane | Pokaz obejmuje syntetyczną flotę, pokrycie, sprawy, weryfikację, raporty i działania. Przed rozmową przejdź scenariusz na wybranym zestawie demonstracyjnym i zapisz wersję materiału. [Demo PL](../pilot/PILOT-DEMO.pl.md) · [Demo EN](../pilot/PILOT-DEMO.en.md) |
| Budowa i testy Windows | Dowód CI na Windows Server | Końcowy commit PR #73 przeszedł 12 kontroli. Na scaleniu przed etapem 18 przeszły m.in. natywne WPF, testy instalatorów oraz ich cyklu życia. W tym przebiegu porównanie czasu aktualizacji definicji Defendera z `Get-MpComputerStatus` zakończyło się niepowodzeniem. Weryfikuj nowy `main` na jego własnym przebiegu CI. [PR #73](https://github.com/trolomaniak/SentinelAI/pull/73) · [CI scalonego `ac541ac`](https://github.com/trolomaniak/SentinelAI/actions/runs/48405057034) |
| Paczka dla klienta | Oczekuje na potwierdzenie | Aktualna paczka wymaga budowy z czystego `main`, podpisania zawartości kluczem właściciela i sprawdzenia SHA-256 obu instalatorów oraz dokumentów. W CI używa się tymczasowych kluczy i danych demonstracyjnych. [Instrukcja budowania](../SETUP.md) · [Checklista](../pilot/PILOT-TEST-CHECKLIST.md) |
| Instalacja u klienta | Oczekuje na odbiór | Brakuje potwierdzonych wyników z dwóch fizycznych komputerów z Windows 10 22H2 x64 i Windows 11 x64 na jednej podsieci. Wskaż opiekuna IT, termin próby, osobę odpowiedzialną za odzyskanie danych i decyzję o uruchomieniu. [Checklista](../pilot/PILOT-TEST-CHECKLIST.md) |

## Co pokazać i jak zmierzyć efekt

Zaproponuj pilot jednej firmie, na jednej podsieci, początkowo z 5–15 komputerami i opiekunem IT. Uzgodnij zakres na rozmowie po demo. Na początku zapisz pokrycie, wiek pomiarów i ustalenia do sprawdzenia. Na końcu użyj tych samych dwóch okresów UTC w raportach kierowniczym i technicznym. Zapisz liczbę wspólnych komputerów, potwierdzone naprawy, braki danych, przypadki mylących wyników i czas wsparcia. Za potwierdzenie przyjmij świeży pomiar, który spełnia warunki weryfikacji. [Metoda raportowania](../REPORTING.md#pilot-outcomes)

Etap 18 dodaje dwa odczytowe sprawdzenia dla wybranego urządzenia. Wynik dotyczy obserwacji zapisanych w Core i wskazuje stan dowodów oraz ich czasy. Ręczne przekazanie sprawy działa przez wcześniej skonfigurowany publiczny webhook HTTPS, z podpisem i potwierdzeniem administratora. Wynik pozytywny oznacza akceptację HTTP. Potwierdzenie utworzenia zgłoszenia pochodzi z systemu odbiorcy. Odbiór demonstracyjny wykorzystuje dane i odbiorcę syntetycznego. [Materiały PL](../pilot/SentinelAI-przewodnik-IT.pl.md) · [Materiały EN](../pilot/SentinelAI-IT-guide.en.md)

## Dowód wydania i próba dwóch komputerów

1. Dla zatwierdzonego `main` zapisz pełny SHA, link do CI, status zadań, wersję paczki i klasę klucza. CI sprawdza sumy obu instalatorów, manifestu aktualizacji i czterech materiałów. Do Actions trafiają osobne artefakty `SentinelAI-Setup-win-x64`, `SentinelAI-Agent-Setup-win-x64` i `SentinelAI-Pilot-Release-documents`. Ten ostatni zawiera cztery materiały, `SHA256SUMS.txt` i podpisany manifest aktualizacji, co pozwala sprawdzić komplet paczki testowej lokalnie. [Definicja CI](../../../.github/workflows/ci.yml)
2. Na komputerze budowania wydania użyj właścicielskiego klucza aktualizacji i publicznego klucza licencji. Wypisz SHA-256 obu instalatorów na komputerze budowania oraz na A i B i porównaj je z paczką. Podpis zawartości i manifestu oraz status Authenticode instalatorów zapisz osobno. [Checklista](../pilot/PILOT-TEST-CHECKLIST.md) · [Model podpisywania](../SECURITY.md)
3. Na A zainstaluj Core z lokalnym Agentem, a na B Agenta dołączonego do A po rzeczywistej sieci. Zapisz komputery, wersje systemów, role, język, zgodność przypiętego certyfikatu, czasy świeżego heartbeat, inwentaryzacji i telemetrii oraz wynik pracy w Desktop. Zapisz też przebieg instalacji, odtworzenia i podstawowych operacji PL/EN. [Próba Windows](../SETUP.md#manual-check-on-windows-10-22h2) · [Karta dowodów](../pilot/PILOT-TEST-CHECKLIST.md#13-evidence-record)

Publikację wydania, udostępnienie środowiska oraz wysłanie materiału wybiera właściciel po odbiorze. Na potrzeby rozmowy wykorzystaj dokumenty [SentinelAI dla firm](../pilot/SentinelAI-dla-firm.pl.md) i [SentinelAI for business](../pilot/SentinelAI-for-business.en.md).
