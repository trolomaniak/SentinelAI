# Zarządzanie flotą

W SentinelAI Desktop otwórz **Flota**. Wyszukaj komputer albo zawęź listę według grupy, krytyczności lub stanu raportowania. Wszystkie role mogą przeglądać flotę. Administrator zarządza grupami, przypisaniami i kodami dołączania.

Komputer można przypisać do jednej grupy. W polu właściciela można wpisać osobę lub zespół odpowiedzialny za urządzenie. Jeśli znaczenie urządzenia zostało ustalone, wybierz krytyczność. Profile wymagań Windows ustawia się w obszarze **Profile bezpieczeństwa**. [Profile i wyjątki](PROFILE-I-WYJATKI.pl.md)

Jawna krytyczność z floty ma pierwszeństwo w bieżącym wyniku ryzyka, części raportu opisującej bieżące ryzyko i nowych pomiarach historii. Po jej wyczyszczeniu Core używa deklaracji z konfiguracji urządzenia lub wartości domyślnej zasad.

1. Przy planowanym dołączeniu wybierz grupę, właściciela i krytyczność, a następnie wydaj jednorazowe kody dla wybranego adresu Core. Możesz wydać od 1 do 50 kodów ważnych od 1 do 168 godzin. Dostępne miejsca zależą od liczby aktywnych kodów na liście Desktop, która mieści 2 000 pozycji.
2. Przekaż osobie instalującej kod i zaufany `SentinelAI-Agent-Setup.exe`. Core zastosuje przypisanie, gdy Agent wykorzysta kod podczas dołączania.
3. Po instalacji wróć do floty i sprawdź czas ostatniego sygnału Agenta oraz czas zebrania inwentarza. Liczba niewykorzystanych kodów pokazuje dostępne dołączenia. Sygnał jest aktualny przez 5 minut, a inwentarz domyślnie przez 12 godzin. Dopiero aktualny sygnał i inwentarz potwierdzają, że Agent raportuje.
4. Porównaj zgłoszoną wersję z wersją oferowaną przez Core. Sprawdź datę pomiaru, jeśli dane są stare lub brakuje wersji. Podpisany mechanizm aktualizacji działa na komputerze Agenta, a w Desktop jego wynik widać po otrzymaniu nowszego raportu.

Odtworzenie kopii przywraca grupy i przypisania z wybranego punktu oraz unieważnia niewykorzystane kody. Przy przeniesieniu Core użyj świeżej instalacji. Wydaj nowe kody z wybranymi przypisaniami dla zdalnych Agentów dołączanych do nowego Core. [Kopie i odzyskiwanie](KOPIE-I-ODZYSKIWANIE.pl.md)

[Dołączanie komputerów i instalator Agenta (EN)](../SETUP.md#adding-computers-enrollment-codes-and-agent-setup) · [Dane floty i ograniczenia (EN)](../FLEET-MANAGEMENT.md)
