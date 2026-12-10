# DMARC agregatni izvještaji: MariaDB, XML i dmarcian (faza 4, R5)

Ovaj dokument je predaja za **Člana 4 (izvještavanje i analiza)**.

**Stanje (10. 12. 2026.):**
- Naredbe `dmarc db-setup`, `dmarc import` i `dmarc report` su
  implementirane, jedinično testirane i **izvedene na Receiveru za seriju
  `none-r-0`**. Rezultati su u odjeljku „Izmjereni rezultati R5“.
- **Nisu još izvedene** serije za `p=quarantine`, `p=reject` i strože
  usklađivanje, ni usporedba prije i poslije optimizacije.
- Prije izvođenja, iz read-only provjera Receivera (koraci 0–0f), bilo je
  poznato:
  - MariaDB 10.11 je aktivan;
  - baza i korisnik `opendmarc` ne postoje;
  - `dbc_install='false'`;
  - Perl moduli DBI i DBD::mysql postoje;
  - sva tri alata (`opendmarc-import`, `opendmarc-reports`,
    `opendmarc-expire`) čitaju `OPENDMARC_PASSWORD`.
- Sve što nije izmjereno označeno je kao **NIJE PROVJERENO**.

dmarclab ne izrađuje izvještaje sam. Rade ih alati paketa OpenDMARC
(`opendmarc-import`, `opendmarc-reports`) uz službenu shemu baze iz paketa.
dmarclab provjerava preduvjete, alatima sigurno predaje lozinku i provjerava
njihov rezultat. Vlastiti generator ni parser DMARC izvještaja ne postoji.
XML se čita samo radi provjere da sadrži isključivo laboratorijske podatke.

## Upozorenje: `opendmarc-importstats` se ne koristi

`opendmarc-importstats` nema opciju `--help`: svaki poziv odmah radi posao
(prema skripti paketa):
1. HistoryFile preimenuje u `opendmarc.dat.OLD.<pid>`;
2. pokrene `opendmarc-import`;
3. **nakon uspješnog uvoza arhivu obriše.**

Tako je nastala `/var/lib/opendmarc/opendmarc.dat.OLD.6073`. Uvoz tada nije
uspio jer baza još nije postojala, pa je arhiva sačuvana. Kopija je u
`results/opendmarc-before-db.txt`.

dmarclab `opendmarc-importstats` nikad ne poziva. Ne pokrećite ga ručno.

## Izmjereni rezultati R5 (serija `none-r-0`)

Izvedeno na Receiveru; rezultate je javio korisnik, a XML je u
`results/reports/none-r-0/` (izvan Gita, u zajedničkoj mapi).

| Korak | Rezultat |
|---|---|
| `dmarc db-setup` (dry-run, pa `--apply`) | uspješno: baza i korisnik `opendmarc` stvoreni, tablice iz sheme paketa učitane, prijava kao `opendmarc` uspjela |
| `dmarc import … opendmarc.dat.OLD.6073 --series none-r-0 --apply` | uvezeno točno 7 zapisa; poruka u bazi 0 → 7; kopija `/var/lib/opendmarc/archive/none-r-0.dat` |
| SHA-256 izvornika prije i nakon uvoza | jednak: `2ec8909c44e960e573dde19608f78055ddb43d005b28d76b561a8e6b72ec08ec`; arhiva je sačuvana |
| `dmarc report --series none-r-0 --interval 172800 --copy-to … --apply` | `opendmarc-reports --test` izradio je jedan XML bez slanja e-pošte; provjera baze prije i poslije i provjera laboratorijskih podataka prošle su; datoteka je kopirana |
| Datoteka | `primatelj.test!tvrtka.test!1796685496!1796858296.xml` (obični XML, 6093 B, 7 `<record>`, SHA-256 kopije na hostu `4f05956ce58183eb5aeba11f82b12cf3ccf6ebe9c40d363bc312118da357719c`) |
| Neovisna provjera | parsirano standardnom bibliotekom Pythona; korijenski element `feedback` |

Time je potvrđeno:
- `opendmarc-import --input=` radi s instaliranom verzijom;
- za ovu arhivu svaki `job` dao je točno jedan redak u `messages`;
- `--interval 172800` obuhvatio je svih 7 poruka;
- `--test` nije promijenio broj poruka ni `lastsent` (inače bi naredba
  javila grešku).

Prema XML-u izvještaj pokriva razdoblje od 2026-12-07 23:18:16 do
2026-12-09 23:18:16 UTC (`date_range`, vrijeme sata Receivera).

Ponašanje `opendmarc-import` kod duplikata i dalje NIJE PROVJERENO (nije
ni pokušano, jer ga dmarclab sprječava).

### Opažanja u dmarcianu (ručni upload, XML-to-Human Converter)

| Prikaz | Vrijednost |
|---|---|
| Valjanost | `Valid XML` |
| Ukupno poruka | 7 |
| DMARC compliance | 28,57 % (2/7) |
| SPF compliance | 14,29 % (1/7) |
| DKIM compliance | 28,57 % (2/7) |
| Kategorija `Forwarders / Illegitimate data` | svih 7 poruka |
| Kategorija `DMARC Capable` | `NO DATA TO DISPLAY` |
| Izvorne IP adrese | `192.168.50.10` i `192.168.50.30`, s različitim SPF i DKIM rezultatima |
| Detalji (hover) | `Override Reason: local_policy`, `Override Comment: arc=fail` |

**Kako tumačiti ova opažanja.** To je prikaz i klasifikacija dmarciana, a
ne apsolutna istina o pojedinim scenarijima.

- **Postoci odgovaraju XML-u.** U `policy_evaluated` dva od sedam redaka
  imaju `dkim=pass`, a jedan od njih i `spf=pass`. To daje 2/7 za DMARC i
  DKIM te 1/7 za SPF.
- **„Illegitimate data“ ne znači da je svih 7 poruka palo na DMARC.** Dvije
  poruke su prema XML-u DMARC usklađene. Kategorija je dmarcianova
  procjena izvora: privatne laboratorijske adrese bez poznatog
  pošiljatelja ili usluge nemaju gdje drugdje biti razvrstane. Isto vrijedi
  za prazno `DMARC Capable`.
- **`local_policy` / `arc=fail`** OpenDMARC 1.4 upisuje u `reason` svakog
  retka. U laboratoriju nema ARC zaglavlja. Uz `p=none` je
  `disposition=none` u svim recima, pa ovo nije stvarno nadjačavanje
  politike, nego napomena OpenDMARC-a.
- **Redak u agregiranom XML-u ne može se pouzdano povezati sa S1–S7.** Nema
  Message-ID-a ni queue ID-a, a retci s istom IP adresom i istim
  rezultatima izgledaju jednako. Povezivanje sa scenarijima radi se preko
  HistoryFilea (`job`) i `mail.log`, a ne preko dmarciana. Vidi
  [scenarios.md](scenarios.md), „Izmjereni rezultati“.

## Kako nastaju izvještaji

1. OpenDMARC za svaku ocijenjenu poruku dopisuje zapis u HistoryFile
   `/var/lib/opendmarc/opendmarc.dat` (postavljen u R2). Bilježe se samo
   poruke za domene s DMARC zapisom (`RecordAllMessages` je isključen), pa
   S6 (`primatelj.test`) nije u HistoryFileu.
2. Arhivirani HistoryFile uvozi se u bazu `opendmarc`: `dmarc import`, koji
   poziva `opendmarc-import`.
3. `opendmarc-reports` iz baze izrađuje XML za svaku domenu s `rua=`. Za
   `tvrtka.test` to je `reports@tvrtka.test`. Izrađuje se s
   `dmarc report`, uvijek uz `--test`.
4. Provjereni XML kopira se u `/mnt/dmarc/results/reports/<serija>/` i
   **ručno** učitava u dmarcian.

## Lozinka baze

- Lozinka postoji samo na Receiveru, u `/root/.opendmarc-db`:
  - root:root, dozvole 600;
  - točno 48 heksadecimalnih znakova.
- Stvara je `dmarc db-setup` (`secrets.token_hex`, O_EXCL). Nikad se ne
  ispisuje.
- Svako čitanje provjerava datoteku i odbija:
  - simboličku poveznicu;
  - drugog vlasnika;
  - drugačije dozvole;
  - neočekivan sadržaj.

  Poruke o greškama nikad ne sadrže lozinku.
- Kako lozinka putuje:
  - **MariaDB (`CREATE USER`):** SQL kroz stdin, nikad kroz argumente.
  - **Provjera prijave:** privremena datoteka s opcijama klijenta, u
    privatnoj mapi (700, datoteka 600), koja se odmah briše.
  - **`opendmarc-import` i `opendmarc-reports`:** varijabla okruženja
    `OPENDMARC_PASSWORD`, samo za taj proces. Postavljaju se i
    `OPENDMARC_DB`, `OPENDMARC_USER`, `OPENDMARC_DBHOST` i `OPENDMARC_PORT`,
    da zalutala varijabla ne usmjeri alat na drugu bazu.
- Ispis alata prolazi kroz filtar koji lozinku zamjenjuje s `***`.
- Read-only upiti (stanje baze, broj poruka, duplikati) idu kao MariaDB root
  preko lokalnog socketa, bez lozinke.
- Zadana lozinka skripti („opendmarc“) nikad se ne koristi, jer je
  `OPENDMARC_PASSWORD` uvijek postavljen.
- Ograničenje: root može pročitati okruženje procesa
  (`/proc/<pid>/environ`). To je prihvatljivo, jer root ionako čita
  `/root/.opendmarc-db`.

## Svi koraci na Receiveru

Sve naredbe traže sudo i rade samo na Receiveru. Bez `--apply` samo
provjeravaju i prikazuju; s `--apply` traže potvrdu `[y/N]`.

```
cd /mnt/dmarc
```

### 1. Read-only provjera prije početka

```
sudo ls -l /var/lib/opendmarc/
sudo sha256sum /var/lib/opendmarc/opendmarc.dat.OLD.6073
sha256sum results/opendmarc-before-db.txt
```

Oba SHA-256 moraju biti jednaka: arhiva je ista kao kopija na hostu.

### 2. Baza i korisnik: `dmarc db-setup`

```
sudo python3 -B -m dmarclab dmarc db-setup
sudo python3 -B -m dmarclab dmarc db-setup --apply
```

**Probni prikaz provjerava:**
- je li MariaDB aktivan;
- shemu paketa `/usr/share/dbconfig-common/data/opendmarc/install/mysql`
  (ispisuje SHA-256; mora sadržavati
  `CREATE DATABASE IF NOT EXISTS opendmarc;`);
- da baza i korisnik `opendmarc` ne postoje.

Ako baza ili korisnik već postoje, naredba stane i ništa ne mijenja.
Postojeća baza se ne koristi ponovno, ne popravlja i ne briše; o tome se
treba dogovoriti. Postojeća datoteka s lozinkom koristi se samo ako prođe
sve provjere.

**`--apply` redom:**
1. stvara `/root/.opendmarc-db` ako ne postoji;
2. učitava shemu paketa;
3. izvodi `CREATE USER 'opendmarc'@'localhost'` i
   `GRANT ALL ON opendmarc.* TO 'opendmarc'@'localhost'` (prijedlog iz
   sheme paketa, ograničen na tu bazu);
4. prijavljuje se kao `opendmarc` i provjerava tablice (`domains`,
   `ipaddr`, `messages`, `reporters`, `requests`, `signatures`).

**Ograničeno vraćanje.** Ako bilo koji korak ne uspije, uklanja se samo ono
što je stvorilo to pokretanje (baza i korisnik prije njega nisu postojali):
- korisnik `opendmarc`;
- baza, ali samo ako nijedna tablica nema redaka;
- datoteka s lozinkom, ali samo ako ju je stvorilo to pokretanje i ako je
  nepromijenjena.

Sve što se ne može ukloniti ispiše se za ručnu provjeru.

### 3. Uvoz postojeće arhive kao serije `none-r-0`: `dmarc import`

Postojeća arhiva `opendmarc.dat.OLD.6073` je **zasebna serija `none-r-0`**
(odluka korisnika). Ne spaja se s budućom serijom `none-r`.

```
sudo python3 -B -m dmarclab dmarc import /var/lib/opendmarc/opendmarc.dat.OLD.6073 --series none-r-0
sudo python3 -B -m dmarclab dmarc import /var/lib/opendmarc/opendmarc.dat.OLD.6073 --series none-r-0 --apply
```

Sadržaj arhive (iz kopije na hostu) je 7 zapisa:

| Job | Scenarij |
|---|---|
| 90179404BC | S1 |
| C3CAA404BA | S2 |
| 7A8B3404BA | S3 |
| 87946404D2 | S4 |
| C759D404BC | S5 |
| B3A05404A0 | S7, 1. slanje (21:07 UTC) |
| A886F404BA | S7, 2. slanje (21:55 UTC) |

S6 nije u arhivi. Stanje zaštite (`--remove-ar`) pri pojedinom slanju S7
nije zabilježeno u `results/`.

**Što naredba radi:**
- Izvornu arhivu samo čita: ne mijenja je, ne premješta i ne briše.
- Prihvaća samo običnu datoteku izravno u `/var/lib/opendmarc/`, nikad
  živi `opendmarc.dat` (u koji OpenDMARC piše) i nikad simboličku poveznicu.
- Svaka oznaka `job` mora biti alfanumerička i jedinstvena u arhivi.
- Kopira arhivu u `/var/lib/opendmarc/archive/none-r-0.dat`:
  - mapa je root:root 700, a kopija root:root 600;
  - kopija se stvara uz O_EXCL;
  - postojeća kopija prihvaća se samo ako ima isti SHA-256;
  - kopija se uspoređuje s izvornikom (SHA-256) prije uvoza.
- Uvozi **kopiju**: `opendmarc-import --verbose --input=<kopija>`.

**Tri zaštite od dvostrukog uvoza.** Ponašanje `opendmarc-import` pri
zapisima koji već postoje NIJE PROVJERENO. Zato se ne oslanjamo samo na
`UNIQUE KEY(reporter, date, jobid)` tablice `messages`:
1. **Popis uvezenih arhiva** `/var/lib/opendmarc/archive/imported.txt`
   (SHA-256, serija, putanje). Arhiva ili naziv serije koji su već na popisu
   se odbijaju.
2. **Oznake poruka (`jobid`) u bazi.** Ako je ijedna oznaka iz arhive već u
   tablici `messages`, uvoz se odbija.
3. **Broj poruka.** Prije uvoza mora biti isti kao u provjeri. Nakon uvoza
   mora narasti točno za broj zapisa u arhivi; za `none-r-0` to je +7.

Ako broj nakon uvoza ne odgovara, ili `opendmarc-import` vrati grešku:
- serija se ne upisuje na popis;
- kopija i izvornik ostaju;
- djelomično uvezene oznake u bazi blokiraju ponovni pokušaj;
- stanje se tada provjerava ručno, zajedno.

**Provjereno na seriji `none-r-0`:**
- `--input=` radi;
- 7 zapisa dalo je točno 7 redaka u `messages`.

Za druge arhive to se i dalje provjerava brojem poruka nakon svakog uvoza.

### 4. XML izvještaji bez slanja: `dmarc report`

```
sudo python3 -B -m dmarclab dmarc report --series none-r-0 --interval 172800
sudo python3 -B -m dmarclab dmarc report --series none-r-0 --interval 172800 \
    --copy-to /mnt/dmarc/results/reports/none-r-0 --apply
```

**Probni prikaz ispisuje:**
- broj poruka u bazi i raspon `date` (vrijeme MariaDB-a);
- zahtjeve za izvještaj (domena, `rua`, `lastsent`);
- točnu naredbu.

Ništa ne pokreće.

**`--interval` je obavezan** jer zadanih 86400 s možda ne obuhvaća poruke
iz serije. Kako `opendmarc-reports` iz njega određuje razdoblje NIJE
PROVJERENO. Vrijednost se bira prema rasponu iz probnog prikaza, npr.
172800 (dva dana) za `none-r-0` (poruke od 9. 12. 2026.).

**`--apply` radi sljedeće:**
1. **Pokreće isključivo**
   `opendmarc-reports --test --verbose --utc --interval=<N>`. Opcija za
   stvarno slanje ne postoji.
2. **Radi u novoj mapi**
   `/var/lib/opendmarc/reports/<serija>/<UTC vrijeme>/` (root:root 700).
   Raniji XML se nikad ne prepisuje.
3. **Provjerava bazu prije i poslije.** Broj poruka i zahtjevi za izvještaj
   (uključujući `lastsent`) moraju ostati isti; inače naredba javi grešku.
   Prema ispisu pomoći skripte `--test` znači „don't send reports (implies
   --keepfiles --noupdate)“, ali to se provjerava, ne pretpostavlja.
4. **Provjerava svaku nastalu datoteku** (`.xml`, `.gz` ili `.zip`; ostalo
   se odbija):
   - XML mora biti ispravan i korijen mora biti `feedback`;
   - DOCTYPE i ENTITY nisu dopušteni;
   - svaka domena (`domain`, `header_from`, `envelope_from`, `envelope_to`,
     `org_name`) mora biti `tvrtka.test`, `primatelj.test` ili njihova
     poddomena;
   - adresa u `email` mora biti u tim domenama;
   - svaki `source_ip` mora biti u `192.168.50.0/24`.
5. **Kopira samo ako sve datoteke prođu provjeru**, i samo uz izričit
   `--copy-to` (apsolutna putanja, bez zadane vrijednosti):
   - kopija je bajtno ista, uz provjeru SHA-256;
   - postojeće datoteke se ne prepisuju;
   - izvorne datoteke ostaju netaknute.

   Ako ijedna provjera ne prođe, ništa se ne kopira.

**Provjereno na seriji `none-r-0`:** `--test` ostavlja jedan obični XML
po domeni, imena `<reporter>!<domena>!<početak>!<kraj>.xml`.

**NIJE PROVJERENO:** otvara li `--test` ipak SMTP vezu prema
127.0.0.1:25. Skripta stvara `Net::SMTP` objekt prije petlje izvještaja.
Izvještaj e-poštom nije poslan, ali sama veza nije provjerena u
`mail.log`.

### 5. Kopija za dmarcian (ručno, na hostu)

1. Pregledati XML u `results/reports/<serija>/`. Smije sadržavati samo
   `tvrtka.test`, `primatelj.test` i adrese `192.168.50.0/24`.
2. Ručno učitati datoteku u dmarcian (XML-to-human pregled / upload).
   Učitavaju se samo ti sintetički laboratorijski izvještaji.
3. Laboratorij ostaje izoliran: ništa se ne šalje iz laboratorija na javne
   adrese.

## Buduće serije: rotacija HistoryFilea (NIJE PROVJERENO)

dmarclab namjerno nema opciju za rotaciju živog HistoryFilea. Nije
dokazano kako se OpenDMARC ponaša nakon što se datoteka u koju piše
preimenuje. Prijedlog ručnog postupka na kraju serije, dok se ne šalje
testna pošta (prazan red: `sudo postqueue -p`):

```
SERIES=none-r
sudo mv /var/lib/opendmarc/opendmarc.dat /var/lib/opendmarc/opendmarc.dat.$SERIES
sudo python3 -B -m dmarclab dmarc import /var/lib/opendmarc/opendmarc.dat.$SERIES --series $SERIES
```

Prije prve stvarne upotrebe treba izmjeriti:
1. Nastaje li nakon sljedeće poruke nova `opendmarc.dat`, s vlasnikom
   `opendmarc`: `sudo stat -c '%U:%G %a' /var/lib/opendmarc/opendmarc.dat`.
2. Ne završava li zapis te poruke u preimenovanoj datoteci (usporediti
   oznake `job` s `mail.log`).

Tek nakon toga postupak se može smatrati provjerenim.

## Stvarno slanje izvještaja e-poštom (zasebna odluka)

`dmarc report` nikad ne šalje. Slanje na `reports@tvrtka.test` je zasebna
odluka i izvodi se ručno, tek kada je `--test` provjeren:

```
cd /var/lib/opendmarc/reports
sudo sh -c 'OPENDMARC_PASSWORD="$(cat /root/.opendmarc-db)" opendmarc-reports --verbose --utc --keepfiles \
    --smtp-server=127.0.0.1 --report-email=postmaster@primatelj.test --report-org=primatelj.test'
```

- **Opcija `--smtp-server`:** skripta instalirane verzije prihvaća
  `--smtp-server` (`GetOptions`). Man stranica navodi `--smtp-host`, koji
  skripta ne poznaje.
- **Opseg i posljedice:**
  - izvještaj ostaje u laboratoriju, jer ga Postfix Receivera za
    `tvrtka.test` predaje Senderu;
  - ovo **mijenja `lastsent`** u bazi.
- **Dolazak se provjerava na Senderu:**
  `python3 -B -m dmarclab mail fetch --user reports --server mail.tvrtka.test --last 3`

## Usporedba prije i poslije optimizacije

Svaka serija ima svoju arhivu HistoryFilea i vlastiti XML.

| Serija | DNS zapis | Scenariji |
|---|---|---|
| `none-r-0` | `p=none; adkim=r; aspf=r` | S1–S5 i S7 prije i poslije zaštite (postojeća arhiva) |
| `none-r` | `p=none; adkim=r; aspf=r` | S1–S8 |
| `quarantine-r` | `p=quarantine; adkim=r; aspf=r` | S1–S5, S7 |
| `reject-r` | `p=reject; adkim=r; aspf=r` | S1–S5, S7 |
| `reject-s` | `p=reject; adkim=s; aspf=s` | S1, S8 |

Usporedba `r` i `s` ima smisla samo uz S8, jer S1–S7 koriste točno
`tvrtka.test`.

## Predaja Članu 4

**Gotovo** (Član 2, 10. 12. 2026.):
- baza i korisnik;
- uvoz serije `none-r-0`;
- XML za `none-r-0` i njegov upload u dmarcian.

**Ne ponavljati.** `db-setup --apply` i uvoz `none-r-0` su izvedeni.
Ponovni pokušaj naredbe će odbiti, ali ih nema razloga pokretati.
Read-only provjera stanja:
- `sudo python3 -B -m dmarclab dmarc db-setup` (bez `--apply`) završava
  porukom „Greška: MariaDB: baza opendmarc i korisnik opendmarc već
  postoji…“ i ništa ne mijenja. To je očekivano;
- `sudo cat /var/lib/opendmarc/archive/imported.txt` prikazuje uvezene
  serije.

Član 4 preuzima, uz dogovor s Članom 3, koji šalje poruke:
1. **Rotaciju HistoryFilea:** izmjeriti je na kraju serije `none-r` (vidi
   „Buduće serije“).
2. **Uvoz** sljedećih serija (`none-r`, `quarantine-r`, `reject-r`,
   `reject-s`) s `dmarc import`, svaku pod novim nazivom.
3. **XML** za svaku seriju s `dmarc report` (uvijek `--test`), kopija u
   `results/reports/<serija>/` i ručni upload u dmarcian.
4. **Analizu i usporedbu** serija prije i poslije optimizacije te završni
   izvještaj i zaključke.
