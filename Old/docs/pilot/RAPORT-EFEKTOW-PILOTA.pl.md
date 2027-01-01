# Raport efektów pilota

1. Zaloguj się jako administrator w Desktop na komputerze z Core i otwórz **Raporty**.
2. Wybierz **Wyniki pilota – raport kierowniczy** albo **Wyniki pilota – raport techniczny**. Ustaw okres bazowy i okres oceny. Każdy może objąć od 1 do 90 pełnych dni UTC. Okres bazowy musi się zakończyć przed początkiem okresu oceny. Domyślne daty obejmują ostatnie dwa pełne siedmiodniowe okresy UTC.
3. Wybierz **Wygeneruj raport**, sprawdź oba okresy i użyj **Zapisz HTML**. Wygeneruj oba warianty z tymi samymi datami. Jeśli zmienisz wariant lub datę, wygeneruj dokument ponownie. Nazwa pliku zawiera oba okresy i wariant. [Obsługa raportów w Desktop](../DESKTOP-RISK-REPORTS.md)

## Interpretacja pomiarów

- Raport kierowniczy pokazuje liczby zbiorcze i czasy pomiarów. Raport techniczny podaje także odcisk polityki punktacji, wyniki par pomiarów komputerów, identyfikatory kontroli, źródła i czasy obserwacji.
- Core używa ostatniego zachowanego pomiaru z każdego okresu. Porównanie surowej punktacji obejmuje te same identyfikatory komputerów w obu pomiarach. Wymaga tej samej zapisanej polityki punktacji. Zapisane odtworzenie kopii od chwili pomiaru bazowego wstrzymuje porównanie. Core może wznowić pomiary przed zapisaniem audytu odtworzenia. Raport pokazuje wielkość obu grup, komputery wspólne i komputery obecne tylko w jednym pomiarze. Na punktację mogą wpływać wiek obserwacji, utrata pokrycia, zmiana krytyczności i decyzje operatorów. [Historia ryzyka](../RISK-HISTORY.md)
- Dla każdego okresu Core ocenia dziś najnowsze zachowane zlecenie danej kontroli dla danego komputera. Naprawa jest potwierdzona, gdy świeży pomiar zebrany i odebrany po zleceniu pokazuje spełnienie wymagania. Po odnotowanym odtworzeniu kopii potrzebny jest pomiar wykonany po odtworzeniu. W raporcie widać odrębnie oczekiwanie, nieaktualność, nieznany stan i nadal niespełnione wymagania. Jedno wymaganie może wystąpić w obu okresach. Świeższy pomiar, starzenie obserwacji lub zmiana sprawy mogą wpłynąć na późniejszy raport. [Weryfikacja napraw](../REMEDIATION-VERIFICATION.md)

Przekazując klientowi wynik pilota, użyj raportów wygenerowanych z pomiarów jego wdrożenia. Dane demonstracyjne służą do pokazania obsługi. Przed przekazaniem raportu technicznego uwzględnij obecność identyfikatorów komputerów i alertów. [Limity i format API](../REPORTING.md#pilot-outcomes)
