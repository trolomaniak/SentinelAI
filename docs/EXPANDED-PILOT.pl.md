# Plan rozbudowanego pilota SentinelAI

Zakres zatwierdzony przez właściciela: realizacja kolejno, od backupu i odzyskiwania. Plan rozpoczął się po PR #55: poprawki raportów, warunków CVE i SQLite oraz historia Defendera. Ta lista jest planem; nie oznacza dostarczenia wszystkich funkcji.

| Kolejność | Obszar | Wynik dla użytkownika | Stan |
| --- | --- | --- | --- |
| 1 | Backup i odzyskiwanie | Szyfrowane kopie, harmonogram, retencja, eksport, weryfikacja i sprawdzone odtworzenie | Scalone w PR #56. Testy lokalne i Windows przeszły |
| 2 | Powiadomienia bezpieczeństwa | Krytyczne wykrycia, utrata monitoringu, grupowanie, opcjonalny e-mail/webhook i historia dostarczenia | Scalone w PR #57 |
| 3 | Pokrycie monitoringu | Dostępność źródeł, luki i wiek danych każdego urządzenia | Scalone w PR #59 |
| 4 | Pulpit operacyjny Overview | Problemy wymagające działania, zmiany i stan pracy administratora | Scalone w PR #60 |
| 5 | Historia i trendy | Pomiary organizacji i urządzeń, wersja polityki, przyczyny zmian, okresy 24 godziny i 7/30/90 dni | Scalone w PR #61 |
| 6 | Katalog oprogramowania | Wyszukiwanie aplikacji w firmie, wersje i historia zmian | Scalone w PR #62 |
| 7 | Centrum podatności | CVE i produkty w skali firmy, dotknięte urządzenia i priorytety aktualizacji | Scalone w PR #63 |
| 8 | Obsługa zagrożeń Defendera | Chronologia jednego wykrycia oraz powiązanie z alertem i sprawą | Scalone w PR #64 |
| 9 | Sprawy i zadania naprawcze | Właściciel, terminy, komentarze i powiązane ustalenia | Scalone w PR #65 |
| 10 | Weryfikacja napraw | Oddzielenie deklaracji operatora od potwierdzenia świeżymi danymi | Scalone w PR #66 |
| 11 | Profile i wyjątki | Wymagania dla grup urządzeń, uzasadnienie i wygaśnięcie odstępstw | Scalone w PR #67 |
| 12 | Aktualizacje i restarty | Brakujące aktualizacje zgłoszone przez Windows, błędy instalacji, oczekiwanie na restart, czas od ostatniego uruchomienia systemu i plan prac | Scalone w [PR #68](https://github.com/trolomaniak/SentinelAI/pull/68). [Instrukcja pilota](pilot/AKTUALIZACJE-I-RESTARTY.pl.md) |
| 13 | Konta, role i MFA | Osobne konta, role Administrator, Technik i Czytelnik, uwierzytelnianie TOTP i obsługa sesji | Scalone w [PR #69](https://github.com/trolomaniak/SentinelAI/pull/69) · [Instrukcja pilota](pilot/KONTA-ROLE-I-MFA.pl.md) |
| 14 | Audyt i diagnostyka | Historia operacji z wynikiem i lokalnie zapisywany pakiet diagnostyczny dla wsparcia | Scalone w [PR #70](https://github.com/trolomaniak/SentinelAI/pull/70) · [Instrukcja pilota](pilot/AUDYT-I-DIAGNOSTYKA.pl.md) |
| 15 | Zarządzanie flotą | Grupy, właściciele, krytyczność, planowane dołączanie komputerów i stan raportowania oraz wersji Agentów | Scalone w [PR #71](https://github.com/trolomaniak/SentinelAI/pull/71) · [Instrukcja pilota](pilot/ZARZADZANIE-FLOTA.pl.md) |
| 16 | Raport efektów pilota | Raport techniczny i kierowniczy, naprawy potwierdzone świeżym pomiarem i porównanie dwóch okresów | Scalone w [PR #72](https://github.com/trolomaniak/SentinelAI/pull/72) · [Instrukcja pilota](pilot/RAPORT-EFEKTOW-PILOTA.pl.md) |
| 17 | Dodatkowe kontrole Windows | Wybrane ASR, Secure Boot, TPM, Credential Guard, definicje Defendera i zmiany lokalnych administratorów | Scalone w [PR #73](https://github.com/trolomaniak/SentinelAI/pull/73) · [Instrukcja pilota](pilot/KONTROLE-WINDOWS.pl.md) |
| 18 | Kontrolowane działania i integracje | Dwa sprawdzenia Core z wynikiem i audytem oraz ręczne przekazanie sprawy do adaptera zgłoszeń | [Instrukcja pilota](pilot/DZIALANIA-I-ZGLOSZENIA.pl.md) |

Zależności mogą wymagać wspólnych podstaw technicznych, np. tożsamości przed przydzielaniem uprawnień do działań. Takie podstawy należy opisać w zadaniu i zachować rozdział między funkcją już dostarczoną a planowaną. Każdy etap obejmuje polski i angielski interfejs, testy odpowiadające ryzyku zmiany oraz aktualizację dokumentacji.

Backup przechowywany na komputerze centralnym pomaga przy błędach danych. Ochrona przed utratą tego komputera wymaga także wyeksportowanego archiwum oraz osobnego pliku klucza odzyskiwania. Certyfikat LAN obecnej instalacji jest nieprzenośny; scenariusz migracji musi jawnie obsłużyć nowe zaufanie Agentów.
