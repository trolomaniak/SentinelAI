# Działania i zgłoszenia

Zaloguj się jako administrator w Desktop na komputerze z Core, a następnie otwórz **Działania i zgłoszenia**.

## Sprawdź urządzenie

1. Wybierz aktywny komputer oraz **Sprawdź raportowanie** lub **Sprawdź kontrole Windows**.
2. Przejrzyj wybór i zatwierdź sprawdzenie. Core oceni zapisane obserwacje tego komputera. Historia pokaże czas, wynik i aktualność danych.
3. Użyj identyfikatora działania, aby znaleźć jego zlecenie w audycie. Pełny wynik sprawdzenia pozostaje w historii w tym widoku.

Sprawdzenia korzystają z odczytów dostępnych na Core. Widok rozróżnia pomiar aktualny, częściowy, nieaktualny, brakujący i z czasem wyprzedzającym zegar Core. Przy kontroli Windows licznik określa liczbę odczytanych źródeł. Nowsze pomiary napływają w cyklu raportowania Agenta.

## Przekaż sprawę do systemu zgłoszeń

1. Włącz integrację z adapterem zgłoszeń tylko po przygotowaniu jego publicznego webhooka HTTPS na porcie 443. Wygeneruj 32 losowe bajty i ustaw ten sam tekst Base64 jako sekret podpisu w Core i u odbiorcy. Nowy sekret ma od 32 do 512 bajtów UTF-8. Zapisany wcześniej sekret działa do czasu wymiany. Desktop pokazuje origin odbiorcy i stan konfiguracji sekretu.
2. Wybierz sprawę i sprawdź podgląd identyfikatora, wersji, statusu i opcjonalnego terminu. Potwierdź nazwę odbiorcy i wysłanie.
3. Odczytaj status w historii doręczeń. Przyjęcie oznacza odpowiedź HTTP `2xx` od adaptera. Numer zgłoszenia i faktyczne utworzenie potwierdź w systemie odbiorcy. Przy wyniku nieznanym sprawdź adapter przed dalszym działaniem.

Core przechowuje potwierdzenie próby dla danego adresu i sprawy. Po odtworzeniu kopii integracja wymaga ponownego ustawienia i włączenia. Operator wdrażający adapter odpowiada za weryfikację podpisu i deduplikację po identyfikatorze sprawy. [Kontrakt, historia i limity](../CONTROLLED-OPERATIONS.md)
