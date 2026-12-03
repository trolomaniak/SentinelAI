# Aktualizacje i restarty

W SentinelAI Desktop otwórz **Aktualizacje i restarty**. Wyszukaj komputer według nazwy lub identyfikatora. Po wybraniu urządzenia zobaczysz brakujące aktualizacje zgłoszone przez Windows, zapisane błędy instalacji, stan oczekiwania na restart i czas od ostatniego uruchomienia systemu w chwili pomiaru.

Sprawdź dostępność i daty danych. Raport Agenta i pomiar Windows Update mają osobne progi aktualności po 18 godzin. Czas ostatniego udanego wyszukiwania Windows Update ma odrębny próg 24 godzin. Aktualne dane o restarcie mogą towarzyszyć starszej migawce Windows Update lub katalogowi bez daty. Lista pochodzi z lokalnego katalogu Windows Update lub WSUS i zależy od polityki urządzenia. Jeśli odczyt jest niepełny, zbyt stary lub niedostępny, sprawdź stan w używanym w firmie narzędziu aktualizacji. **Odśwież** w Desktop wczytuje dane z Core. Skanowanie, instalację i restart wykonuje się w ramach procedury utrzymania w firmie.

Setup i Agent Setup instalują zadanie odczytu lokalnego katalogu i historii Windows Update. Odczyt działa w tle przy instalacji, po uruchomieniu komputera i co godzinę. Aktualizacja samego pliku Agenta zachowuje pomiary restartu. Do wdrożenia zadania potrzebna jest odpowiednia paczka Setup.

Zwróć uwagę na datę i kod błędu. Historia może nadal pokazywać nieudaną próbę, po której aktualizacja została zainstalowana. Stan oczekiwania na restart wynika ze znaczników Windows. Jeżeli części znaczników nie udało się odczytać i żaden z odczytanych nie wskazuje restartu, stan pozostaje nieznany. Czas od uruchomienia może uwzględniać uśpienie lub hibernację, a szybkie uruchamianie może zachować poprzednią sesję systemu.

W szczegółach komputera sprawdź wskazówki i powiązane otwarte sprawy. W **Sprawach i zadaniach** utwórz lub otwórz sprawę, powiąż urządzenie i wpisz zadania, właścicieli i terminy. Po wykonaniu pracy wróć do pomiarów, kiedy Agent prześle świeże dane. [Sprawy i zadania](SPRAWY-I-ZADANIA.pl.md) · [Źródła i ograniczenia (EN)](../WINDOWS-MAINTENANCE.md)
