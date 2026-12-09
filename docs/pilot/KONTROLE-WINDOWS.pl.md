# Kontrole Windows

W Desktop otwórz **Urządzenia**, wybierz komputer i rozwiń **Kontrole Windows**. Widok jest dostępny dla administratora, technika i czytelnika. Sprawdź datę zebrania i odbioru obserwacji. Core wskazuje pomiar starszy niż trzy godziny, datę wyprzedzającą zegar Core oraz brak danych. Przy każdym źródle widać wynik odczytu. Nieznana wartość ma osobną etykietę.

- **ASR** pokazuje ustawione tryby trzech reguł obejmujących procesy potomne Office, wykonywalną zawartość tworzoną przez Office oraz pliki wykonywalne z poczty i webmaila.
- **Secure Boot** pokazuje stan zgłoszony przez Windows na urządzeniu z UEFI. **TPM** pokazuje wykrytą obecność i znaną wersję specyfikacji.
- **Credential Guard** rozróżnia stan konfiguracji i działania. **Definicje Defendera** pokazują zgłoszony stan, wersję, czas ostatniej aktualizacji, wiek w chwili pomiaru i tryb Defendera.
- **Zmiany członkostwa w grupie Administratorzy** pokazują dodane i usunięte identyfikatory SID między dwoma kompletnymi pomiarami. Rozwiń przedział w historii, aby zobaczyć listy. Luki w pomiarach i odtworzenie kopii rozpoczynają nowy punkt odniesienia. Zmiany wykonane i cofnięte pomiędzy próbkami mogą pozostać niewidoczne.

Agent odczytuje dane w swoim cyklu telemetrii z uprawnieniami usługi LocalService. Na dostępność źródeł wpływają edycja Windows, sprzęt i konfiguracja. Do ustalenia dokładnej chwili zmiany lub jej wykonawcy użyj dziennika Windows. [Źródła, limity i zgodność](../WINDOWS-CONTROLS.md)
