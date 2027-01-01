# Audyt i diagnostyka

Zaloguj się jako administrator i otwórz **Audyt i diagnostyka** w SentinelAI Desktop. Wybierz operację i kliknij **Zastosuj filtr**. Użyj **Wczytaj wcześniejsze wpisy**, aby przejść do starszych wyników. Przy wpisie widać czas UTC, operację, wynik i dane rozpoznanego operatora. Jeśli Core zna cel operacji, widać też jego rodzaj i identyfikator.

Core zapisuje rozpoczęcie przed obsłużeniem operacji objętej audytem. Wynik **Zaakceptowane** może oznaczać zlecenie pracy lub etap logowania wymagający dokończenia. Jeżeli po awarii widzisz wynik **Przerwano**, sprawdź stan w odpowiednim widoku przed ponowieniem. Core przechowuje do 90 dni historii. Rezerwuje do 1 000 miejsc na próby logowania i MFA bez wydanej sesji oraz do 19 000 na pozostałe wpisy. Usuwa starsze wpisy przy zapisie i co godzinę. [Zakres i wyniki (EN)](../AUDIT-AND-DIAGNOSTICS.md#reading-the-history)

Jeżeli wsparcie potrzebuje danych o działaniu Core, kliknij **Zapisz pakiet diagnostyczny** i wskaż plik ZIP. W pliku `core.json` są dane o wersji, środowisku pracy Core, stanie nasłuchu dla Agentów i zbiorczej aktualności danych. `audit-summary.json` zawiera liczbę operacji według rodzaju i wyniku w ostatnich siedmiu dniach. Pakiet zapisuje się lokalnie. Jego przekazanie to osobna czynność operatora. [Zawartość pakietu (EN)](../AUDIT-AND-DIAGNOSTICS.md#saving-a-support-package)

Zaszyfrowana kopia Core obejmuje zachowaną historię audytu. Przy odzyskiwaniu na tym samym komputerze Core zachowuje czytelne bieżące wpisy, a w razie utraty danych lub migracji korzysta z historii z archiwum. Po zatwierdzonym odtworzeniu w audycie pojawia się wpis z identyfikatorem kopii. [Kopie i odzyskiwanie](KOPIE-I-ODZYSKIWANIE.pl.md)
