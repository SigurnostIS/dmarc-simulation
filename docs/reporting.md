# DMARC agregatni izvještaji: MariaDB, XML i dmarcian (faza 4, R5)

Ovaj dokument je predaja za **Člana 4 (izvještavanje i analiza)**.

**Stanje:** postupak je pripremljen iz read-only provjera instaliranih
paketa na Receiveru (koraci 0–0d). **U laboratoriju još nije izveden.**
Dijelovi označeni kao „pretpostavka“ potvrđuju se pri prvom izvođenju.

Ništa se ne izvodi iz Python aplikacije. Izvještaje rade alati paketa
OpenDMARC (`opendmarc-import`, `opendmarc-reports`). dmarclab nema vlastiti
generator ni parser XML-a.

## Kako nastaju izvještaji

1. OpenDMARC za svaku ocijenjenu poruku dopisuje zapis u HistoryFile
   `/var/lib/opendmarc/opendmarc.dat` (postavljen u R2).
2. Na kraju serije HistoryFile se arhivira i uvozi u bazu `opendmarc`
   (`opendmarc-import`).
3. `opendmarc-reports` iz baze izrađuje XML izvještaj za svaku domenu s
   `rua=`. Za `tvrtka.test` to je `reports@tvrtka.test`.
4. XML se kopira u `results/reports/` na hostu i **ručno** učitava u
   dmarcian.

Bilježe se samo poruke za domene koje imaju DMARC zapis
(`RecordAllMessages` je isključen). S6 (`primatelj.test`) zato vjerojatno
neće biti u izvještajima.

## Lozinka baze

- Lozinka postoji samo na Receiveru, u `/root/.opendmarc-db` (root:root,
  600).
- Alati je dobivaju preko varijable okruženja `OPENDMARC_PASSWORD`, koju
  oba alata čitaju (provjereno u skriptama paketa).
- Lozinka se nikad ne upisuje u naredbeni redak, repozitorij, dokumentaciju
  ni `results/`.
- Zadana lozinka skripti („opendmarc“) ne smije se koristiti.

## Jednokratna priprema baze (Receiver)

0. Provjera je li dbconfig-common pri instalaciji već nešto postavio (ispisuju
   se samo imena, nikad lozinka):
   ```
   sudo grep -E '^dbc_(install|dbtype|dbname|dbuser|dbserver)=' /etc/dbconfig-common/opendmarc.conf
   sudo mariadb -e "SHOW DATABASES LIKE 'opendmarc'; SELECT user, host FROM mysql.user WHERE user='opendmarc';"
   ```
   Ako baza ili korisnik već postoje, stati i dogovoriti se. Ne brisati ništa
   bez dogovora.

1. Lozinka, shema iz paketa i korisnik s pravima samo na bazu `opendmarc`.
   Sve se izvodi u root ljusci, tako da lozinka ne prolazi kroz argumente
   naredbi:
   ```
   sudo -i
   umask 077
   [ -e /root/.opendmarc-db ] || openssl rand -hex 24 > /root/.opendmarc-db
   chmod 600 /root/.opendmarc-db && ls -l /root/.opendmarc-db
   mariadb < /usr/share/dbconfig-common/data/opendmarc/install/mysql
   mariadb <<SQL
   CREATE USER IF NOT EXISTS 'opendmarc'@'localhost' IDENTIFIED BY '$(cat /root/.opendmarc-db)';
   GRANT ALL ON opendmarc.* TO 'opendmarc'@'localhost';
   SQL
   exit
   ```
   - Shema paketa sama izvodi `CREATE DATABASE IF NOT EXISTS opendmarc` i
     `CREATE TABLE IF NOT EXISTS`, pa je ponovno pokretanje bezopasno.
   - `GRANT ALL ON opendmarc.*` odgovara zakomentiranom prijedlogu iz sheme
     paketa i ograničen je na tu bazu.
   - Lozinka je heksadecimalna, pa nema problema s navodnicima u SQL-u.

2. Provjera:
   ```
   sudo mariadb -e 'SHOW TABLES' opendmarc
   ```

3. Mape za arhive i XML (samo root):
   ```
   sudo install -d -o root -g root -m 700 /var/lib/opendmarc/archive /var/lib/opendmarc/reports
   ```

## Serija mjerenja

Serija je jedan skup poruka uz istu DNS politiku, npr. `none-r`,
`quarantine-r`, `reject-r` ili `none-s` (S8 sa strogim usklađivanjem). Na
kraju svake serije, dok se ne šalje testna pošta:

```
SERIES=none-r-1
sudo mv /var/lib/opendmarc/opendmarc.dat /var/lib/opendmarc/archive/$SERIES.dat
sudo sh -c 'OPENDMARC_PASSWORD="$(cat /root/.opendmarc-db)" opendmarc-import --verbose < /var/lib/opendmarc/archive/'"$SERIES"'.dat'
sudo mkdir -p /mnt/dmarc/results/reports/$SERIES
sudo cp /var/lib/opendmarc/archive/$SERIES.dat /mnt/dmarc/results/reports/$SERIES/
```

- Ovo je službeni postupak paketa (`mv`, pa uvoz), kao u
  `opendmarc-importstats`. Razlika je što arhiva ostaje kao dokaz, a ne
  briše se.
- **Pretpostavka:** OpenDMARC HistoryFile otvara iznova za svaku poruku,
  pa nakon `mv` sljedeća poruka stvara novu datoteku. Nakon prve iduće
  poruke provjeriti
  `sudo stat -c '%U:%G %a' /var/lib/opendmarc/opendmarc.dat` (očekuje se
  vlasnik `opendmarc`).

## XML izvještaji

Prvo pokretanje **uvijek** je s `--test`. Prema skripti paketa, `--test`
znači: bez slanja, uz `--keepfiles --noupdate`, pa ostaju datoteke u
trenutnoj mapi i baza se ne mijenja.

```
cd /var/lib/opendmarc/reports
sudo sh -c 'OPENDMARC_PASSWORD="$(cat /root/.opendmarc-db)" opendmarc-reports --test --verbose --utc'
sudo ls -l /var/lib/opendmarc/reports
```

Stvarno slanje na `reports@tvrtka.test`, uz zadržavanje datoteka:

```
cd /var/lib/opendmarc/reports
sudo sh -c 'OPENDMARC_PASSWORD="$(cat /root/.opendmarc-db)" opendmarc-reports --verbose --utc --keepfiles \
    --smtp-server=127.0.0.1 --report-email=postmaster@primatelj.test --report-org=primatelj.test'
```

- Koristi se `--smtp-server`, jer to prihvaća skripta instalirane verzije
  (`GetOptions`). Man stranica navodi `--smtp-host`, koji skripta ne poznaje.
- Poslužitelj je Postfix Receivera. Za `tvrtka.test` on poštu predaje
  Senderu, pa izvještaj ostaje unutar laboratorija.
- Pošta s 127.0.0.1 ne prolazi DMARC ocjenu (zadani `IgnoreHosts`).
- **Pretpostavka:** `--interval` (zadano 86400 s) određuje razdoblje
  izvještaja. Pri prvom pokretanju bilježi se što je stvarno obuhvaćeno.

Dolazak izvještaja provjerava se na Senderu:

```
python3 -B -m dmarclab mail fetch --user reports --server mail.tvrtka.test --last 3
```

Kopija za dmarcian:

```
sudo cp /var/lib/opendmarc/reports/* /mnt/dmarc/results/reports/$SERIES/
```

## dmarcian (ručno, na hostu)

1. Pregledati XML. Smije sadržavati samo `tvrtka.test`, `primatelj.test` i
   adrese `192.168.50.0/24`:
   ```
   grep -E 'domain|source_ip|org_name|email' results/reports/<serija>/*.xml
   ```
2. Ručno učitati datoteku u dmarcian (XML-to-human pregled / upload).
   Učitavaju se samo ti sintetički laboratorijski izvještaji, nikad stvarni
   podaci.
3. Laboratorij ostaje izoliran: ništa se ne šalje iz laboratorija na javne
   adrese.

## Usporedba prije i poslije optimizacije

Prijedlog serija, svaku s arhiviranim HistoryFileom i vlastitim XML-om:

| Serija | DNS zapis | Scenariji |
|---|---|---|
| `none-r` | `p=none; adkim=r; aspf=r` | S1–S8 |
| `quarantine-r` | `p=quarantine; adkim=r; aspf=r` | S1–S5, S7 |
| `reject-r` | `p=reject; adkim=r; aspf=r` | S1–S5, S7 |
| `reject-s` | `p=reject; adkim=s; aspf=s` | S1, S8 |

Usporedba `r` i `s` ima smisla samo uz S8, jer S1–S7 koriste točno
`tvrtka.test`.

## Predaja Članu 4

Član 4 preuzima:

1. Jednokratnu pripremu baze. Korake 0–3 izvesti na Receiveru, uz dogovor
   ako baza već postoji.
2. Arhiviranje i uvoz HistoryFilea na kraju svake serije, u dogovoru s
   Članom 3, koji šalje poruke.
3. Izradu XML-a: prvo `--test`, zatim slanje.
4. Kopiranje XML-a u `results/reports/`, pregled i ručni upload u dmarcian.
5. Analizu i usporedbu serija te završni izvještaj i zaključke.

Član 2 je pripremio konfiguraciju (HistoryFile u R2) i ovaj postupak. Baza,
uvoz i izvještaji još nisu izvedeni.
