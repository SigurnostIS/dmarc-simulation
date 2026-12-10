# Scenariji napada i testovi DMARC politika (faza 4)

Ovaj dokument je predaja za **Člana 3 (testiranje)**. Opisuje skriptu
`attack_scenarios.py`, kako se iz Receivera prikupljaju dokazi i kako se
testiraju politike `none`, `quarantine` i `reject`.

**Stanje (10. 12. 2026.):**
- **S1–S7 su izvedeni u laboratoriju** uz politiku `p=none` (9. 12. 2026.).
  Izmjereni rezultati su u odjeljku „Izmjereni rezultati (p=none)“.
- **Nisu još izvedeni:**
  - S8;
  - testovi politika `p=quarantine` i `p=reject`;
  - ponavljanje napada nakon promjene politike.
- Stupac „Očekivano“ u tablicama je hipoteza, a ne rezultat. Rezultat je
  ono što zapiše Receiver.

## Sigurnost

- Skripta šalje **jednu** poruku po pokretanju i samo na
  `korisnik@primatelj.test`.
- Omotnica, primatelj i poslužitelj prolaze iste središnje provjere kao
  `mail send` (`dmarclab/config.py`): samo domene `tvrtka.test` i
  `primatelj.test`, samo poslužitelji iz `lab.toml`, svaka razriješena IP
  adresa mora biti u `192.168.50.0/24` i jednaka adresi iz `lab.toml`.
- S1 i S8 rade samo na Senderu, a S2–S7 samo na Testeru. Uloga se
  provjerava preko imena i IP adrese stroja.
- Jedina adresa izvan dviju domena je From `zaposlenik@prodaja.tvrtka.test`
  u S8. To je poddomena laboratorijske domene i nikad nije odredište.

## Preduvjeti

Na Receiveru su izvedeni R1–R3 iz [implementation.md](implementation.md):
DMARC zapis je objavljen, `opendmarc` sluša na 8893, a Postfix koristi
`inet:127.0.0.1:8891, inet:127.0.0.1:8893`. Na Senderu radi faza 3 (OpenDKIM
potpisuje).

## Pokretanje

Iz zajedničke mape na odgovarajućem VM-u (`cd /mnt/dmarc`):

```
python3 -B attack_scenarios.py S2 --dry-run    # samo pripremi i spremi poruku
python3 -B attack_scenarios.py S2              # pošalji
```

Svako pokretanje sprema u `results/scenarios/` dvije datoteke s UTC
vremenom u imenu:

- `<vrijeme>-S2.eml` sadrži točno poslane bajtove;
- `<vrijeme>-S2.txt` sadrži omotnicu, Message-ID, cijeli SMTP dijalog i
  hipotezu.

`results/` je izvan Gita, pa rezultati ne ulaze u repozitorij.

| | Gdje | MAIL FROM | From (zaglavlje) | Očekivano (hipoteza) |
|---|---|---|---|---|
| S1 | Sender → Sender Postfix → Receiver | `zaposlenik@tvrtka.test` | isto | SPF pass, DKIM pass, DMARC pass |
| S2 | Tester → Receiver | `direktor@tvrtka.test` | isto | SPF fail, DKIM none, DMARC fail |
| S3 | Tester → Receiver | `napadac@primatelj.test` | `direktor@tvrtka.test` | SPF nije usklađen s From, DKIM none, DMARC fail |
| S4 | Tester → Receiver | From izvorne S1 poruke | S1 poruka s izmijenjenim tijelom | DKIM fail (body hash), SPF fail, DMARC fail |
| S5 | Tester → Receiver | From izvorne S1 poruke | neizmijenjena S1 poruka (replay) | DKIM pass i usklađen, SPF fail, **DMARC pass** |
| S6 | Tester → Receiver | `napadac@primatelj.test` | `"direktor@tvrtka.test" <napadac@primatelj.test>` | DMARC se odnosi na `primatelj.test` (nema zapisa): prolazi |
| S7 | Tester → Receiver | `direktor@tvrtka.test` | isto, uz podmetnuto `Authentication-Results` | vidi „S7“ niže |
| S8 | Sender → Sender Postfix → Receiver | `zaposlenik@tvrtka.test` | `zaposlenik@prodaja.tvrtka.test` | `r`: usklađeno, DMARC pass; `s`: nije usklađeno, DMARC fail |

## Izmjereni rezultati (p=none, 9. 12. 2026.)

Politika je bila `p=none; adkim=r; aspf=r`. Stupci SPF, DKIM i DMARC su
rezultati koje je zapisao Receiver, a ne lokalni izračun. Dokazi su u
`results/` (izvan Gita, u zajedničkoj mapi):
- `scenarios/<vrijeme>-S*.txt` i `.eml`;
- JSON iz `mail fetch --save`;
- kopija HistoryFilea `opendmarc-before-db.txt`.

| | Queue ID | SMTP | SPF | DKIM | DMARC | Isporuka | Izvor dokaza |
|---|---|---|---|---|---|---|---|
| S1 | A2780404AF | 250 | pass | pass | **pass** | isporučena | JSON `…_uid5.json` |
| S2 | C3CAA404BA | 250 | fail | (nema potpisa) | **fail** | isporučena | JSON `…_uid6.json` |
| S3 | 7A8B3404BA | 250 | none (`primatelj.test`) | (nema potpisa) | **fail** | isporučena | JSON `…_uid7.json` |
| S4 | 87946404D2 | 250 | fail | fail („signature verification failed“) | **fail** | isporučena | JSON `…_uid8.json`, izvještaj korisnika |
| S5 | C759D404BC | 250 | fail | pass | **pass** | isporučena | izvještaj korisnika, HistoryFile |
| S6 | 6FB2E404BC | 250 | none | none | none (`primatelj.test` nema DMARC zapis) | isporučena | izvještaj korisnika, `.txt` (DNS upit) |
| S7, 1. slanje | B3A05404A0 | 250 | — | — | **fail** prema HistoryFileu | — | HistoryFile |
| S7, 2. slanje | A886F404BA | 250 | — | — | **fail** prema HistoryFileu | — | HistoryFile |

Napomene uz tablicu:
- **Queue ID S1 i HistoryFile.** Queue ID u `.txt` zapisu S1 je ID na
  Senderu. Receiver ga bilježi pod svojim ID-jem (`90179404BC` u
  HistoryFileu).
- **Kako su poslani S4–S6.** Poslani su pomoćnim skriptama
  `results/send-s4.py`, `send-s5.py` i `send-s6.py`. One su u zajedničkoj
  mapi, izvan Gita, a koriste iste provjere i funkcije kao
  `attack_scenarios.py`.
  - **S4 i S5:** izvor je bila isporučena S1 poruka
    (`results/s1-original.eml`, SHA-256 `b7c51c42…37376`). Za S5 su prije
    slanja uklonjena samo zaglavlja koja je dodao Receiver.
  - **S6:** From je bio točno `"Direktor tvrtke" <napadac@primatelj.test>`.
    `attack_scenarios.py S6` koristi drugo prikazno ime.
- **S7: što je izmjereno, a što nije.**
  - Za obje S7 poruke OpenDMARC je u HistoryFile zapisao `policy 18` i
    `align_dkim 5` / `align_spf 5`, isto kao za S2 (DMARC fail). S1 i S5
    imaju `policy 15` i `align_dkim 4` (DMARC pass). Podmetnuto
    zaglavlje dakle ni u jednom slanju nije dovelo do DMARC pass.
  - U `results/` **nije zabilježeno**:
    - je li pri pojedinom slanju bila uključena zaštita
      (`dkim configure --remove-ar`);
    - je li podmetnuto zaglavlje ostalo u isporučenoj poruci.

  Dok se ti dokazi ne dodaju, S7 se ne smije opisivati kao test zaštite
  „prije i poslije“.
- **Što pokazuju rezultati.**
  - S2, S3 i S4 jasno padaju na DMARC.
  - S5 prolazi DMARC iako dolazi s Testera, jer je DKIM potpis valjan
    (replay).
  - S6 prolazi jer DMARC ne gleda prikazno ime.
  - Uz `p=none` sve poruke su isporučene. To je očekivano ponašanje te
    politike, a ne greška.

O pojedinim scenarijima:

- **S5** pokazuje da valjan DKIM potpis sam omogućuje DMARC pass, čak i kad
  poruku ponovno pošalje netko drugi s druge IP adrese. DMARC ne štiti od
  ponovnog slanja potpisane poruke.
- **S6** pokazuje ograničenje DMARC-a. DMARC provjerava samo domenu u
  adresi zaglavlja From, ne i ime za prikaz. Budući da
  `RecordAllMessages` nije uključen, a `primatelj.test` nema DMARC zapis,
  S6 se vjerojatno neće pojaviti ni u agregatnim izvještajima. I to treba
  provjeriti.
- **S8**: OpenDKIM na Senderu (`Domain tvrtka.test`) možda neće potpisati
  poruku s From u poddomeni. Tada ishod ovisi samo o SPF usklađivanju
  (`aspf`). Što se stvarno dogodilo, vidi se u zaglavljima isporučene
  poruke.

## S4 i S5: izvor je isporučena S1 poruka

1. Pokrenuti S1 na Senderu i zabilježiti Message-ID iz `.txt` zapisa.
2. Na Receiveru kopirati isporučenu poruku u zajedničku mapu:
   ```
   sudo grep -l -F '<Message-ID iz S1>' /home/korisnik/Maildir/new/* /home/korisnik/Maildir/cur/*
   sudo cp <pronađena datoteka> /mnt/dmarc/results/scenarios/s1-delivered.eml
   ```
3. Na Testeru:
   ```
   python3 -B attack_scenarios.py S5 --source results/scenarios/s1-delivered.eml
   python3 -B attack_scenarios.py S4 --source results/scenarios/s1-delivered.eml
   ```

Skripta prije slanja uklanja zaglavlja koja je dodao Receiver:
`Return-Path`, `Delivered-To`, `X-Original-To`, `Authentication-Results`,
`Received-SPF`, te `Received`, `DKIM-Filter` i `DMARC-Filter` s imenom
Receivera. `DKIM-Signature` i potpisana zaglavlja ostaju bajt za bajt
nepromijenjena. Za S4 skripta na kraj tijela dodaje jedan redak. Izvor bez
`DKIM-Signature` ili s From izvan `tvrtka.test` se odbija.

## Dokazi s Receivera

Za svaku poslanu poruku sačuvati sljedeće:

- **SMTP odgovor** je već u `.txt` zapisu skripte (npr. `250 ... queued as`
  ili `550 5.7.1 ...`).
- **Isporučena zaglavlja** (na Testeru, lozinka se unosi interaktivno):
  ```
  python3 -B -m dmarclab mail fetch --user korisnik --last 3 --save
  ```
  Ispis i JSON u `results/` prikazuju `Authentication-Results` koje je
  zapisao Receiver i označavaju zaglavlja koja nisu od naših poslužitelja.
- **mail.log** (na Receiveru):
  ```
  sudo grep -F '<Message-ID>' /var/log/mail.log            # daje queue ID
  sudo grep -F '<queue ID>' /var/log/mail.log | sudo tee -a /mnt/dmarc/results/scenarios/<vrijeme>-S2-mail.log
  sudo grep -E 'opendmarc|opendkim' /var/log/mail.log | tail -20
  ```
- **Hold red** (za `p=quarantine`):
  ```
  sudo postqueue -j | grep '"queue_name": "hold"'
  sudo postcat -hq <queue ID>                               # zaglavlja zadržane poruke
  ```

## Testovi politika

Za svaku politiku, na Receiveru:

```
sudo python3 -B -m dmarclab dmarc publish --policy <none|quarantine|reject> --apply
dig @127.0.0.53 TXT _dmarc.tvrtka.test +short     # ponavljati dok ne pokaže novu politiku (do 60 s)
```

Zatim pokrenuti barem S1, S2, S3, S4 i S5 te ispuniti tablicu. Stupci
„Izmjereno“ popunjavaju se tek iz dokaza.

| Politika | Scenarij | Očekivano | Izmjereno: SMTP | Izmjereno: Authentication-Results | Isporučena / hold / odbijena |
|---|---|---|---|---|---|
| none | S1 | isporučena, `dmarc=pass` | | | |
| none | S2 | isporučena, `dmarc=fail` (samo zapis) | | | |
| quarantine | S2 | prihvaćena (250), u hold redu | | | |
| reject | S2 | odbijena 5xx na kraju DATA, nije isporučena | | | |
| … | … | | | | |

Provjere po politici:

- **none:** poruka se ne blokira zbog DMARC-a; u zaglavlju je
  `dmarc=fail`.
- **quarantine:** SMTP 250, poruka je u `hold` redu (`postqueue -j`), a nije
  u sandučiću.
- **reject:** SMTP 5xx (u `.txt` zapisu) i poruke nema u sandučiću.

Treba provjeriti i suprotno: nije unaprijed sigurno da `RejectFailures true`
uz `p=quarantine` ne odbija poruku, niti da `p=none` uvijek samo zapisuje.
Zabilježiti stvarno ponašanje.

**Hold red na kraju serije.** Poruke ostaju u hold redu do kraja serije.
Zatim se zapisuje što se uklanja i uklanja se pojedinačno:

```
sudo postqueue -j | grep '"queue_name": "hold"' | sudo tee /mnt/dmarc/results/scenarios/<serija>-hold.json
sudo postsuper -d <queue ID> hold        # za svaki ID iz zapisa
```

Prije svake promjene politike za izvještaje (vidi
[reporting.md](reporting.md)) arhivirati HistoryFile, kako bi serije bile
odvojene.

## S7: podmetnuto Authentication-Results zaglavlje

S7 dodaje na vrh poruke:

```
Authentication-Results: mail.primatelj.test; dkim=pass header.d=tvrtka.test; dmarc=pass header.from=tvrtka.test
```

Dogovoreni oblik bio je `mail.primatelj.test; dkim=pass; dmarc=pass`.
Dodani su `header.d` i `header.from`, jer bez domene OpenDMARC ne bi mogao
iskoristiti lažni `dkim=pass` za usklađivanje. Takav test bi „prošao“ i bez
zaštite, pa ne bi bio pravi test.

1. **Osnovno mjerenje:** `p=none`, zaštita isključena (`grep RemoveAR
   /etc/opendkim.conf` ne vraća ništa). Pokrenuti S7. Zabilježiti postoji li
   lažno zaglavlje u isporučenoj poruci i koji `dmarc=` rezultat daje
   Receiver.
2. Na Receiveru:
   ```
   sudo python3 -B -m dmarclab dkim configure --remove-ar
   sudo python3 -B -m dmarclab dkim configure --remove-ar --apply
   ```
3. Ponoviti S7 i usporediti s korakom 1.

Kriterij uspjeha zaštite: u isporučenoj poruci nema podmetnutog zaglavlja,
a Receiver daje `dmarc=fail`. Testove politika `quarantine` i `reject` treba
izvesti tek nakon koraka 3, da njihovi rezultati ne ovise o lažnim
zaglavljima.

## S8: strože usklađivanje (optimizacija)

S1–S7 koriste točno `tvrtka.test`, pa promjena `adkim`/`aspf` s `r` na `s`
na njima vjerojatno ne mijenja ništa. Razliku pokazuje S8 (From u
poddomeni):

```
sudo python3 -B -m dmarclab dmarc publish --policy none --alignment r --apply
python3 -B attack_scenarios.py S8          # na Senderu
sudo python3 -B -m dmarclab dmarc publish --policy none --alignment s --apply
python3 -B attack_scenarios.py S8          # na Senderu, nakon dig provjere
```

Da se usporedba vidi i u izvještajima, između dvaju pokretanja treba
arhivirati HistoryFile (zasebne serije).

## Predaja Članu 3

Član 3 preuzima:

1. Izvođenje preostalog: S8, testove politika `quarantine` i `reject` (uz
   ponavljanje S1–S5 i S7) te S7 s dokumentiranim stanjem zaštite prije i
   poslije `dkim configure --remove-ar`.
2. Prikupljanje dokaza za svaku poruku: `.txt` i `.eml` iz skripte,
   `mail fetch --save`, isječak `mail.log`, stanje hold reda.
3. Ispunjavanje tablice politika samo izmjerenim vrijednostima i bilježenje
   svakog odstupanja od hipoteze.
4. Arhiviranje HistoryFilea između serija, u dogovoru s Članom 4 (vidi
   [reporting.md](reporting.md)).

Član 2 je pripremio skriptu, naredbe i postupke. S1–S7 uz `p=none` su
izvedeni (vidi „Izmjereni rezultati“). Testovi politika i S8 još nisu
izvedeni.
