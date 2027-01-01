# Konta, role i MFA

Każda osoba pracuje na swoim koncie SentinelAI. Po aktualizacji dotychczasowy administrator pozostaje właścicielem i loguje się swoim hasłem. Aby włączyć MFA na tym koncie, wybiera **Skonfiguruj uwierzytelnianie wieloskładnikowe** na ekranie logowania. Administrator nadaje dostęp pozostałym osobom w widoku **Konta i sesje**.

Nowe i resetowane hasła mają od 15 do 1024 znaków. Jeśli starsza baza zawiera dodatkowe konta administratorów, Core zachowuje ich nazwy i hasła. Po poprawnej weryfikacji starszego hasła Core aktualizuje jego skrót. MFA pozostaje na tych kontach opcjonalne do czasu jego włączenia lub zresetowania konfiguracji przez administratora. Konta są dostępne w widoku **Konta i sesje**.

- **Administrator** zarządza kontami, wdrożeniem, profilami, wyjątkami, rejestrem ryzyk, powiadomieniami, raportami, kopiami i ustawieniami. Może też wykonywać pracę technika.
- **Technik** przegląda dane, zmienia statusy alertów, prowadzi sprawy i zadania oraz zleca weryfikację napraw.
- **Czytelnik** przegląda m.in. urządzenia, alerty, ryzyko, pokrycie monitoringu, oprogramowanie, podatności i stan aktualizacji Windows.

## Pierwsze logowanie

1. W Desktop wpisz nazwę konta i hasło. Nowe konto wymaga skonfigurowania MFA przed wejściem do programu.
2. Dodaj wyświetlony klucz do aplikacji TOTP z ręcznym wyborem parametrów. Ustaw SHA-256, osiem cyfr i okres 30 sekund. Zapisz dziesięć jednorazowych kodów odzyskiwania w chronionym miejscu i potwierdź ich zapis. Wpisz aktualny ośmiocyfrowy kod z aplikacji, żeby zakończyć konfigurację i aktywować kody odzyskiwania.
3. Przy kolejnych logowaniach wpisuj bieżący kod z aplikacji. Jeśli stracisz do niej dostęp, podaj hasło i jeden niewykorzystany kod odzyskiwania. MFA pozostaje włączone przy kolejnych logowaniach.

Sesja wygasa po 15 minutach. Zaloguj się ponownie, żeby wrócić do pracy. Wylogowanie kończy bieżącą sesję. Administrator może odebrać dostęp odchodzącej osobie lub zmienić jej rolę.

W widoku **Konta i sesje** administrator widzi status konta, stan MFA, liczbę aktywnych sesji i czas ostatniego udanego logowania w UTC. Może zresetować hasło, unieważnić MFA i kody odzyskiwania lub zakończyć wszystkie sesje wybranego konta. Właściciel wykonuje te operacje na własnym koncie samodzielnie. Po zresetowaniu MFA przy kolejnym logowaniu trzeba ponownie je skonfigurować.

Odtworzenie danych na tym samym komputerze zachowuje bieżący rejestr kont, jeśli Core może go odczytać. Obejmuje to aktualne hasła, wyłączone konta, MFA i stan kodów odzyskiwania. Gdy bieżącego rejestru nie da się odczytać, Core korzysta z kopii. Sprawdź wtedy zmiany dostępu od czasu wykonania kopii. [Kopie i odzyskiwanie](KOPIE-I-ODZYSKIWANIE.pl.md)

Przed przeniesieniem Core na inny komputer przygotuj hasło właściciela z wybranego punktu odtworzenia. Jeżeli włączył MFA, przygotuj też jego niewykorzystany kod odzyskiwania z konta zapisanego w kopii. Po odtworzeniu podaj hasło i ten kod, a następnie zresetuj MFA właściciela i skonfiguruj je od nowa. Sekret aplikacji uwierzytelniającej jest chroniony przez Windows na poprzednim komputerze. Zresetuj MFA pozostałych operatorów, których to dotyczy, i poproś ich o ponowną konfigurację. [Opis techniczny (EN)](../OPERATOR-ACCESS.md)
