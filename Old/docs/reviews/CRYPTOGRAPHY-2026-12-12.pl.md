# Przegląd kryptografii SentinelAI

Stan projektu na 12 grudnia 2026 r. Właściciel potwierdził brak działających wdrożeń. Nowe instalacje mogą zacząć od kluczy i formatów v2.

Hipoteza Riemanna dotyczy położenia zer funkcji dzeta. Wniosek o skutecznym ataku na konkretny szyfr lub podpis wymaga wykazanej metody jego złamania. Ocena algorytmów SentinelAI opiera się na ich zastosowaniu, standardach i obsługiwanych systemach. [Opis hipotezy w Clay Mathematics Institute](https://www.claymath.org/millennium/riemann-hypothesis/)

| Zastosowanie | Polityka |
| --- | --- |
| Podpis aktualizacji, składników Setup i katalogu podatności | ML‑DSA‑65 według FIPS 204. Manifest `sentinelai-update-v2` wiąże podpis z przeznaczeniem artefaktu, wersją, kanałem, środowiskiem, adresem, SHA‑256 i długością. |
| Podpis licencji i kluczy pilota | ML‑DSA‑65 z odrębnymi kluczami i typami `sentinelai-lease-v2` oraz `sentinelai-pilot-v2`. Jawnie wskazany klucz publiczny SPKI i ścisły format podpisanej treści. |
| Hasła kont | Nowe i resetowane hasła mają 15–1024 znaki. Core stosuje Argon2id v19, 64 MiB, 3 przebiegi, 4 linie, losową sól i 256-bitowy wynik. Po weryfikacji historycznego hasha Core może zapisać nowszy hash pod tym samym kontem. |
| MFA | Nowe rejestracje używają TOTP z HMAC‑SHA‑256, ośmioma cyframi i okresem 30 s. Potrzebna jest aplikacja z ręcznym wyborem tych parametrów. Core obsługuje pojedyncze użycie kodu, ogranicza liczbę prób i chroni sekret przez DPAPI. |
| Kopie i klucz odzyskiwania | Archiwa używają AES‑256‑GCM i unikalnych nonce poszczególnych fragmentów. Nowy plik `.sakey` `SAIRKY02` używa Argon2id w profilu 64 MiB/3/4 i AES‑256‑GCM. Import obsługuje też `SAIRKY01` z PBKDF2‑HMAC‑SHA‑256. |
| Core i Agent w LAN | Nowe certyfikaty mają nieeksportowalny klucz CNG ECDSA P‑384 i podpis SHA‑384. Agent sprawdza pin SHA‑256 certyfikatu przed wysłaniem poświadczeń. TLS 1.3 jest dostępny tam, gdzie obsługuje go system. Dla Windows 10 pozostaje TLS 1.2 z ograniczeniem do ECDHE i AES‑GCM. |
| Publiczne HTTPS | Klienci usług licencji, aktualizacji i AI oraz opcjonalne punkty HTTPS usług chmurowych jawnie dopuszczają TLS 1.2 i 1.3. Klienci sprawdzają nazwę i łańcuch certyfikatów. Powiadomienia i zgłoszenia używają kontrolowanego transportu HTTPS, a SMTP wymaga STARTTLS. |
| Webhooki zgłoszeń i powiadomień | HMAC‑SHA‑256 obejmuje rzeczywiste bajty żądania. Nowe sekrety mają 32–512 bajtów UTF‑8. Zalecany materiał klucza to 32 losowe bajty zapisane jako Base64. |
| Poświadczenia i sesje | Poświadczenia dołączania i Agentów powstają z 32 losowych bajtów. Core przechowuje ich SHA‑256, a Agent przechowuje własne poświadczenie w DPAPI. Krótkie sesje operatorów używają danych chronionych przez ASP.NET Core i kluczy w pamięci. |
| Sumy i odciski | SHA‑256 służy do sprawdzania artefaktów, przypinania certyfikatu i identyfikowania dowodów. Pochodzenie artefaktu wynika z weryfikacji podpisanego manifestu z przypiętym kluczem. |

Przed zbudowaniem paczki wygeneruj osobne klucze ML‑DSA‑65 dla aktualizacji, katalogu podatności, licencji i kluczy pilota, zgodnie z konfiguracją tych usług. Pary ES256 i podpisane nimi dokumenty v1 są odrzucane na ścieżkach v2. Wersję instalacyjną zbuduj ponownie z zestawem kluczy publicznych przeznaczonych dla tego środowiska. Prywatne klucze pozostają u właściciela. [Aktualizacje](../UPDATES.md) · [Licencje](../LICENSING.md) · [Setup](../SETUP.md)

Podpisy artefaktów i licencji są postkwantowe. Ochrona połączeń TLS zależy od stosu systemowego, a obecna ścieżka LAN dla Windows 10 używa klasycznej kryptografii. Stan bazy poza chronionymi sekretami i kopiami podlega uprawnieniom lokalnego systemu plików. Podpis zawartości Setup i podpis Authenticode pliku EXE są osobnymi kontrolami pochodzenia. [Granice bezpieczeństwa](../SECURITY.md)

Podstawy doboru parametrów. [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) · [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) · [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106#section-4) · [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) · [NIST SP 800‑63B‑4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) · [BouncyCastle.Cryptography 2.7.0](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0)
