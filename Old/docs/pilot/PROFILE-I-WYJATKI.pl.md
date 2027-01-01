# Profile i wyjątki

Otwórz **Profile bezpieczeństwa** w Desktop. Utwórz profil, wybierz wymagania i przypisz do niego komputery. Urządzenia w tym samym profilu korzystają z jednego zestawu wymagań. Żeby przenieść komputer, najpierw usuń jego bieżące przypisanie. Pusty profil możesz zarchiwizować i ponownie otworzyć.

Przy urządzeniu sprawdź stan każdego wymagania. Core pokazuje, czy pomiar je potwierdza, wykazał problem, jest zbyt stary albo nie pozwala ocenić stanu. Czas zebrania i odbioru danych jest podawany w UTC. Wycofany komputer jest oznaczony na liście.

Jeśli dla konkretnego wymagania potrzebujesz odstępstwa, podaj uzasadnienie i datę wygaśnięcia. W uzasadnieniu opisz też zabezpieczenia zastępcze, np. tymczasowe ograniczenie dostępu do sieci. Raport pokazuje aktywne wyjątki i terminy ich wygaśnięcia. Pomija uzasadnienia i nazwiska operatorów. Wyjątek obowiązuje do początku wskazanego dnia w UTC. Przy wymaganiu widać wynik pomiaru, autora, datę i stan wyjątku. Wyjątek można odwołać wcześniej. Usunięcie przypisania albo wymagania usuwa powiązany wyjątek. [Obsługiwane źródła i limity](../SECURITY-PROFILES.md)

## Zasady ryzyka organizacji

Jako administrator rozwiń **Zasady ryzyka organizacji** na liście profili i wybierz **Wczytaj zasady ryzyka**. Wybierz czynnik, porównaj wartość bieżącą z bazową i wpisz nową wagę oraz uzasadnienie. Wybierz **Zapisz wagę**. Aby usunąć zmianę dla tego czynnika, wpisz uzasadnienie i wybierz **Przywróć wartość bazową**. Jeśli ktoś zmienił zasady w międzyczasie, wczytaj je ponownie i sprawdź ostatnie zmiany.

Wagi dotyczą całej organizacji. Zmiana wpływa na bieżące wyniki i kolejne pomiary. Zapisane pomiary historyczne pozostają bez zmian. Waga pewności równa zero może wyłączyć indywidualny wkład danej reguły w wynik. Sam wyjątek nie zmniejsza ryzyka i nie ukrywa alertów.
