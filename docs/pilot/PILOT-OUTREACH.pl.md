# Pierwsze maile do firm (wewnętrzne)

Szablony do pozyskania pierwszych firm pilotażowych. Nie trafiają do wydania: skrypt wydania kopiuje tylko cztery dokumenty dla klienta. Pola w nawiasach kwadratowych uzupełnij przed wysłaniem. Wszystko, co obiecują te maile, musi zgadzać się z [SentinelAI dla firm](SentinelAI-dla-firm.pl.md); po każdej zmianie produktu sprawdź je ponownie.

## Zanim wyślesz

- **Demo i instalacja.** Na pierwszą rozmowę przygotuj pokaz na danych syntetycznych. Po rozmowie uzgodnij mały zakres w jednej sieci i wskazanego opiekuna IT. Link do instalatorów przekazuj po weryfikacji podpisanej paczki i próbie na Windows 10 oraz Windows 11. [Scenariusz demo](PILOT-DEMO.pl.md) · [Checklista odbioru](PILOT-TEST-CHECKLIST.md)
- **Podstawa kontaktu.** Przed wysyłką ustal, czy możesz przesłać danej osobie tę wiadomość, i zachowaj informację o zgodzie lub uzgodnieniu kontaktu. Publiczny adres firmowy ani nazwanie wiadomości „prośbą o zgodę” nie potwierdzają prawa do wysłania opisu produktu lub pilotażu. Poniższy mail 1 już taki opis zawiera; nie traktuj go jako automatycznego wyjątku od zasad dotyczących informacji handlowej. Wątpliwości co do konkretnej listy i sposobu kontaktu wymagają osobnej oceny; ten dokument nie potwierdza legalności wysyłki.
- **Najpierw ciepłe kontakty.** Najbezpieczniej i najskuteczniej zaczynać od osób, które znasz, poleceń i firm, które same zostawiły kontakt (na przykład po rozmowie na wydarzeniu).
- **RODO.** Adres w rodzaju imie.nazwisko@firma.pl to dane osobowe. Pierwszy mail zawiera krótką informację o przetwarzaniu (stopka poniżej). Odnotuj odmowę lub sprzeciw i zakończ kontakt marketingowy. Brak odpowiedzi nie jest zgodą. Ustal okres przechowywania danych kontaktowych i zakres informacji dla odbiorcy; terminy i opis w stopce muszą odpowiadać rzeczywistemu postępowaniu.
- **Jeden mail, jedna firma.** Pisz do konkretnej osoby, nie do listy. Bez śledzenia otwarć, bez załączników w pierwszym mailu i nigdy z instalatorem w załączniku.
- **Nie obiecuj więcej niż pilotaż.** Bez deklaracji zgodności (RODO, NIS2, ISO), bez „gwarancji bezpieczeństwa” i straszenia atakami. Bez wersji na Linuksa lub macOS, dostępu przez przeglądarkę czy zdalnej pomocy, których pilotaż nie ma.

## Do kogo pisać

Firmy z około 5–50 komputerami z Windows 10 22H2 lub Windows 11 (64-bit), w jednym biurze i jednej sieci, bez własnego zespołu bezpieczeństwa: z jedną osobą „od komputerów” albo z zewnętrzną firmą informatyczną. Na przykład:

- biura rachunkowe i kadrowo-płacowe (dane finansowe i osobowe klientów);
- kancelarie prawne, notarialne i doradców podatkowych;
- gabinety i małe przychodnie (dane o zdrowiu);
- biura projektowe, architektoniczne i agencje;
- małe firmy handlowe i produkcyjne z biurem;
- lokalne firmy informatyczne obsługujące małe firmy: jeden partner może przeprowadzić pilotaż u kilku swoich klientów.

Nie pasują: firmy bez komputera, który może pozostać włączony, z komputerami w wielu lokalizacjach lub łączącymi się przez VPN, z komputerami Mac lub Linux, a także firmy, w których Smart App Control lub polityka EDR nie pozwolą uruchomić niepodpisanego instalatora.

## Mail 1: krótki kontakt po wcześniejszym uzgodnieniu

**Temat (do wyboru):**
- Krótkie pytanie o komputery w [nazwa firmy]
- Czy mogę przesłać informację o bezpłatnym pilotażu?
- [Imię], pytanie od [Imię Nazwisko] z [miasto]

```text
Dzień dobry,

zgodnie z [wcześniejsza zgoda lub ustalenie kontaktu, data] piszę w sprawie SentinelAI. Nazywam się [Imię Nazwisko] i tworzę w Polsce program open source do monitorowania wielu komputerów z Windows w jednej sieci lokalnej. Szukam kilku firm takich jak [nazwa firmy], które bezpłatnie wypróbują go u siebie i powiedzą mi szczerze, co o nim myślą.

Czy chcą Państwo otrzymać krótką informację o pilotażu (jedna strona)? Wystarczy odpowiedzieć „tak”. Jeśli temat Państwa nie interesuje, wystarczy krótkie „nie” — nie napiszę ponownie.

Pozdrawiam
[Imię Nazwisko]
[Firma] · [telefon] · [strona internetowa]

---
Adres e-mail mam z [rzeczywiste źródło i uzgodnienie kontaktu]. Administratorem danych jest [Firma, adres]. Używam go do [rzeczywisty cel i podstawa przetwarzania], przez [uzasadniony okres przechowywania]. Informacje o przetwarzaniu i prawach: [link do właściwej informacji]. Kontakt w sprawie danych i sprzeciwu: [adres e-mail].
```

**Wariant dla biura rachunkowego** (zamiast pierwszego akapitu):

```text
zgodnie z [wcześniejsza zgoda lub ustalenie kontaktu, data] piszę w sprawie SentinelAI. Tworzę program do monitorowania wielu komputerów z Windows w jednej sieci lokalnej. W jednym miejscu można sprawdzić stan szyfrowania dysków i antywirusa, ustawienia aktualizacji oraz czas ostatniej odnotowanej instalacji aktualizacji. Biura rachunkowe przechowują dane wielu klientów, dlatego szukam kilku z nich, które bezpłatnie wypróbują program u siebie i powiedzą mi szczerze, co o nim myślą.
```

**Wariant dla firmy informatycznej (partnera):**

```text
zgodnie z [wcześniejsza zgoda lub ustalenie kontaktu, data] piszę w sprawie SentinelAI, programu do monitorowania wielu komputerów z Windows w jednej sieci lokalnej. Na komputerze centralnym widać dane z pozostałych urządzeń, na których działa Agent. Szukam firm informatycznych, które przeprowadzą bezpłatny pilotaż u jednego lub kilku swoich klientów i powiedzą mi, czego brakuje do codziennej pracy.
```

## Mail 2: jedno uzgodnione przypomnienie (opcjonalne)

Użyj wyłącznie wtedy, gdy odbiorca wcześniej zgodził się na taki kontakt lub uzgodnił termin przypomnienia. Brak odpowiedzi na mail 1 nie jest podstawą do kolejnej wysyłki. Uwzględnij każdą późniejszą odmowę lub sprzeciw.

**Temat:** Re: [temat maila 1]

```text
Dzień dobry,

zgodnie z [uzgodnienie przypomnienia] wracam do pytania z [data]: czy mogę przesłać krótką informację o bezpłatnym pilotażu SentinelAI? Jeśli nie, rozumiem i nie będę pisać ponownie.

Pozdrawiam
[Imię Nazwisko]
```

Po braku odpowiedzi na uzgodnione przypomnienie zakończ kontakt. Dane kontaktowe przechowuj zgodnie z rzeczywistym celem i informacją przekazaną odbiorcy.

## Mail 3: informacja o pilotażu (po zgodzie)

**Temat:** SentinelAI — informacja o bezpłatnym pilotażu

```text
Dzień dobry,

dziękuję za zgodę. Krótko o pilotażu:

Czym jest SentinelAI
SentinelAI to program do monitorowania wielu komputerów z Windows w jednej sieci lokalnej. Na komputerze centralnym można sprawdzić stan każdego urządzenia i zobaczyć, co wymaga uwagi.
- czy dyski są zaszyfrowane (BitLocker), antywirus i Microsoft Defender działają, a zapora jest włączona;
- czy aktualizacje Windows są instalowane i czy komputer czeka na ponowne uruchomienie;
- ryzykowne ustawienia, np. wyłączona Kontrola konta użytkownika, stary protokół SMB1 albo automatyczne logowanie;
- podejrzane zdarzenia, np. znalezienie złośliwego oprogramowania, wyłączenie Defendera, wyczyszczenie dziennika zdarzeń, powtarzające się nieudane logowania;
- znane podatności w obsługiwanych programach i wydaniach Windows, po zaimportowaniu podpisanych danych albo pobraniu ich przy włączonym sprawdzaniu aktualizacji; pokazuje też wiek danych i programy, których nie oceniono;
- ocenę ryzyka każdego komputera z wyjaśnieniem, alerty z zalecanym działaniem, rejestr ryzyk firmy i raport za wybrany okres.
Nie zastępuje antywirusa: pokazuje zgłoszony stan obecnej ochrony i nie naprawia automatycznie wykrytych problemów. Instalacja nadaje Agentowi dostęp do potrzebnych dzienników Windows i włącza wymagane audytowanie; podpisane aktualizacje mogą wymieniać własne komponenty programu.

Dane zostają w firmie
Telemetria jest przechowywana na komputerze centralnym w Państwa sieci; standardowy pilotaż nie wysyła jej do nas. Sprawdzanie aktualizacji na serwerze dostawcy jest opcjonalne i domyślnie wyłączone. Osobno skonfigurowana funkcja AI wymaga uprawnienia i zgody na sesję, a wysyła jedynie ograniczony kontekst wybranego alertu; klucz pilotażowy jej nie włącza. Program i raporty są po polsku.

Warunki pilotażu
- bezpłatnie, zwykle przez 30–90 dni, bez limitu komputerów i bez zobowiązań;
- potrzebny jest komputer, który pozostaje włączony, Windows 10 22H2 lub Windows 11 (64-bit) na każdym komputerze i wszystkie komputery w jednej sieci lokalnej;
- w zamian proszę o dwie krótkie rozmowy: po pierwszym tygodniu i pod koniec pilotażu;
- po zakończeniu monitorowanie działa dalej; program można w każdej chwili odinstalować, a dane zostają, dopóki sami ich nie usuną.

Uczciwie: to wersja pilotażowa. Nie przeszła jeszcze niezależnego audytu bezpieczeństwa, a instalatory nie mają jeszcze podpisu wydawcy Authenticode, więc Windows może wyświetlić ostrzeżenie SmartScreen. Szczegóły i ograniczenia opisuje dokument „SentinelAI dla firm”: [link].

Jeśli to brzmi interesująco, proponuję 20-minutową rozmowę, żeby sprawdzić, czy SentinelAI pasuje do Państwa firmy: [dwa–trzy terminy] albo [link do kalendarza].

Pozdrawiam
[Imię Nazwisko]
[Firma] · [telefon] · [strona internetowa]
```

## Mail 4: przed instalacją (po rozmowie)

Użyj po zapisaniu wyniku odbioru wydania i uzgodnieniu terminu instalacji z opiekunem IT.

**Temat:** SentinelAI — przygotowanie do instalacji [data]

```text
Dzień dobry,

dziękuję za rozmowę. Przed instalacją [data, godzina] proszę przygotować:

1. Komputer centralny, który pozostanie włączony, z Windows 10 22H2 lub Windows 11 (64-bit), ze stałym adresem IP (np. rezerwacją DHCP) albo nazwą, którą znajdą pozostałe komputery.
2. Ustawienie sieci firmowej w Windows na „prywatną” (nie „publiczną”) na komputerze centralnym.
3. Konto administratora Windows na każdym komputerze, który chcą Państwo dodać, i listę tych komputerów.
4. Wolny port TCP 5443 na komputerze centralnym (przewodnik IT opisuje, jak to sprawdzić).

Pliki instalacyjne i sumy kontrolne SHA-256 są tutaj: [link do strony pobierania]. Przed uruchomieniem proszę sprawdzić sumę kontrolną — instrukcję zawiera przewodnik IT: [link]. Nie wysyłam instalatorów w załącznikach.

Klucz pilotażowy prześlę osobnym mailem w dniu instalacji. Szczegóły techniczne dla osoby od IT: [link do przewodnika IT].

Pozdrawiam
[Imię Nazwisko]
```

**Osobny mail z kluczem** (w dniu instalacji): krótki tekst z kluczem z `tools/pilot-license issue --customer "<firma>" --days <dni>` i datą końca pilotażu. Bez innych danych w tym samym mailu.

## Mail 5: przed końcem pilotażu (około 7 dni przed końcem)

**Temat:** SentinelAI — pilotaż kończy się [data]

```text
Dzień dobry,

pilotaż SentinelAI kończy się [data]. Monitorowanie będzie działać dalej, a Desktop wyświetli prośbę o kontakt.

Bardzo pomoże mi odpowiedź na pięć pytań (wystarczą krótkie zdania albo rozmowa [termin]):
1. Co było najbardziej przydatne?
2. Co było niezrozumiałe albo zbędne?
3. Czy coś ważnego zostało pominięte?
4. Czy instalacja i codzienne korzystanie były proste?
5. Czy chcieliby Państwo korzystać z SentinelAI dalej i na jakich warunkach?

Jeśli chcą Państwo kontynuować, prześlę nowy klucz, który przedłuży pilotaż. Jeśli nie, program można odinstalować w Ustawieniach Windows → Aplikacje (opis w przewodniku IT); dane zostają na komputerze centralnym, dopóki sami ich nie usuną.

Dziękuję za pomoc
[Imię Nazwisko]
```

## Krótkie odpowiedzi na częste pytania

- **„Czy widzicie nasze dane?”** Standardowy pilotaż przechowuje telemetrię u Państwa. Opcjonalne sprawdzanie aktualizacji łączy się z serwerem dostawcy; oddzielna funkcja AI wysyła ograniczony kontekst wybranego alertu dopiero po konfiguracji, uzyskaniu uprawnienia i zgodzie na sesję. Klucz pilotażowy nie włącza AI.
- **„Czy to spowolni komputery?”** Zbieranie i przesyłanie danych ma ograniczenia rozmiaru i częstotliwości. Wpływ na pracę konkretnych komputerów sprawdzimy w pilotażu; nie obiecujemy braku obciążenia.
- **„Czy to zastępuje antywirusa?”** Nie. Sprawdza, czy antywirus i inne zabezpieczenia są włączone i działają.
- **„Czy to zapewnia zgodność z RODO lub NIS2?”** Nie deklarujemy zgodności z żadnymi normami ani przepisami. Program pomaga zobaczyć stan zabezpieczeń komputerów; ocenę zgodności robi się osobno.
- **„Ile to będzie kosztować po pilotażu?”** [Uzupełnij przed wysyłką; do czasu decyzji: „Pilotaż jest bezpłatny i nie zobowiązuje. Warunki dalszego korzystania ustalimy razem, także na podstawie Państwa opinii.”]
- **„Dlaczego Windows ostrzega przed instalatorem?”** Instalatory pilotażu nie mają jeszcze podpisu wydawcy Authenticode; Windows może ostrzegać o nieznanym wydawcy. Podpisane paczki wewnątrz instalatora i suma kontrolna SHA-256 nie zastępują podpisu wydawcy. Plik i sumę pobieramy z zaufanego kanału dostawcy.
