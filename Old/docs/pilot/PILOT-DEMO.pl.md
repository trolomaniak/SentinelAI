# Demo pilota SentinelAI

Scenariusz na 10 minut dla osoby odpowiedzialnej za IT i właściciela małej firmy. Użyj izolowanej instalacji i danych syntetycznych. Na początku powiedz, że urządzenia, alerty, sprawy i wyniki raportów są danymi demonstracyjnymi. [Wersja angielska](PILOT-DEMO.en.md)

## Przygotowanie

- Przygotuj dwa urządzenia demonstracyjne o nazwach **Demo-Biuro** i **Demo-Ksiegowosc**, przykładową sprawę z ustaleniem oraz dwie pary obserwacji w rozłącznych okresach UTC. Jedna próbka powinna pokazywać świeży pomiar, a druga lukę lub niedostępne źródło. Przećwicz też wariant bez danych porównawczych.
- Przygotuj raport kierowniczy i techniczny z tych samych dwóch okresów. W przypadku krótkiego pokazu miej wcześniej zapisane pliki HTML. Dobierz przykład, w którym świeży pomiar potwierdza jedno ustalenie i pozostawia drugie w stanie oczekiwania. [Raport efektów pilota](RAPORT-EFEKTOW-PILOTA.pl.md)
- Zaloguj się do Desktop przez imienne konto demonstracyjnego administratora. Konfigurację zgłoszeń pozostaw wyłączoną podczas pokazu. Do omówienia doręczenia użyj zarejestrowanego wyniku z odbiorcy syntetycznego uruchomionego w testach. Chroń kody, klucze i dane logowania przed pokazaniem na ekranie. [Konta i MFA](KONTA-ROLE-I-MFA.pl.md)

## Przebieg

| Czas | Pokaż |
| --- | --- |
| 0–2 min | Otwórz **Przegląd** i **Flotę**. Pokaż grupę urządzeń oraz ostatni kontakt obu Agentów. Wskaż wartość biznesową dla osoby, która musi zdecydować, czym zająć się najpierw. |
| 2–4 min | Otwórz wybrane urządzenie i pokaż **Kontrole Windows**. Porównaj stan z czasem pomiaru i dostępnością źródła. W **Aktualizacjach i restartach** wskaż oczekujący restart oraz podstawę odczytu. Wyjaśnij, że różnica w członkostwie grupy Administratorzy dotyczy dwóch próbek. |
| 4–6 min | Otwórz sprawę z właścicielem, terminem i dowodem. Pokaż status pracy operatora oraz wynik weryfikacji po kolejnym świeżym pomiarze. Wyjaśnij, skąd Core bierze potwierdzenie i co widzi operator, kiedy danych brakuje. |
| 6–8 min | W **Działaniach i zgłoszeniach** wybierz urządzenie, pokaż zakres jednego z dwóch sprawdzeń i je potwierdź. Pokaż lokalny wynik odczytu oraz odpowiadający mu wpis audytu. Przy przekazaniu sprawy pokaż podgląd pól albo syntetyczny przebieg testowy. Akceptacja HTTP oznacza przyjęcie przez odbiorcę, a utworzenie zgłoszenia potwierdza jego system. |
| 8–10 min | W **Raportach** pokaż oba warianty i wybrane okresy UTC. Dla kierownictwa wskaż liczbę wspólnych komputerów i potwierdzonych napraw. Dla IT pokaż czasy i źródła obserwacji. Zapytaj, które jedno zadanie rozmówca chciałby zweryfikować podczas pilota. |

Na koniec ustal, czy firma ma wspólną podsieć, komputer centralny i opiekuna IT. Uzgodnij kryteria pilotażu w osobnej rozmowie. Przekazanie instalatora zależy od przygotowania podpisanej paczki i zapisania wyniku próby na Windows 10 i 11. [Checklista odbioru](PILOT-TEST-CHECKLIST.md) · [Pierwszy kontakt](PILOT-OUTREACH.pl.md)
