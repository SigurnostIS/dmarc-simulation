# DMARC laboratorij – implementacija (Član 2)

Ovaj dokument opisuje Python CLI aplikaciju `dmarclab` i postupak provjere
svake faze u laboratoriju DMARC-LAB.

## Faza 1 – konfiguracija, identitet, stanje, DNS i osnovna pošta

Faza 1 je isključivo za čitanje: ne mijenja konfiguraciju nijednog
virtualnog stroja i ne zahtijeva `sudo`.

### Struktura

| Datoteka | Namjena |
|---|---|
| `lab.toml` | uloge strojeva, imena, IP adrese, korisnici pošte, očekivani servisi (bez lozinki) |
| `dmarclab/config.py` | učitavanje i provjera `lab.toml`, prepoznavanje uloge stroja, središnja laboratorijska ograničenja |
| `dmarclab/system.py` | pokretanje naredbi, provjera servisa, milter postavki i mrežnih portova |
| `dmarclab/dns_records.py` | DNS upiti (`dig`) prema 192.168.50.20 |
| `dmarclab/mail.py` | slanje (SMTP) i dohvat (IMAPS) poruka |
| `dmarclab/auth_results.py` | čitanje zaglavlja `Authentication-Results`, spremanje JSON rezultata |
| `dmarclab/__main__.py` | naredbeni redak |

### Laboratorijska ograničenja

Ograničenja su zadana u kodu (`dmarclab/config.py`), a ne u `lab.toml`, i
nemaju opciju zaobilaženja:

- adrese (From, MAIL FROM, primatelji) moraju biti u domenama `tvrtka.test`
  ili `primatelj.test`;
- SMTP/IMAP poslužitelj mora biti jedan od poslužitelja iz `lab.toml`;
- ime poslužitelja se razrješava i **svaka** dobivena IP adresa mora biti u
  mreži `192.168.50.0/24` i jednaka adresi iz `lab.toml`; veza se zatim
  uspostavlja prema provjerenoj IP adresi;
- za `mail fetch` korisnik mora biti naveden za odabrani poslužitelj; lozinka
  se traži tek nakon što su sve provjere prošle.

### Prijenos na virtualne strojeve (VirtualBox Shared Folder)

1. U VirtualBoxu dodati Shared Folder s direktorijem repozitorija
   (npr. naziv `dmarc-simulation`, opcija Auto-mount).
2. Na VM-u je potreban VirtualBox Guest Additions i članstvo u grupi
   `vboxsf`:
   ```
   sudo usermod -aG vboxsf vboxuser    # zatim se odjaviti i ponovno prijaviti
   ```
3. Direktorij je dostupan kao `/media/sf_dmarc-simulation`. Aplikacija se
   pokreće iz tog direktorija:
   ```
   cd /media/sf_dmarc-simulation
   python3 -m dmarclab --help
   ```

Instalacija paketa nije potrebna (koristi se samo standardna biblioteka
Pythona 3.12).

### Naredbe

```
python3 -m dmarclab status
python3 -m dmarclab dns show <ime> [--type A|AAAA|MX|TXT|PTR|NS|SOA|CNAME]
python3 -m dmarclab mail send --from <adresa> --to <adresa> [--envelope-from <adresa>]
                              [--server <poslužitelj>] [--subject ...] [--body ...]
python3 -m dmarclab mail fetch --user <korisnik> [--server <poslužitelj>] [--last N] [--save]
python3 -m dmarclab mail analyze <datoteka.eml>
```

Izlazni kodovi:

| Naredba | 0 | 1 | 2 |
|---|---|---|---|
| `status` | nema grešaka | barem jedna GREŠKA | – |
| `dns show` | zapis pronađen | greška pri DNS upitu | zapis ne postoji |
| `mail send` | poruka prihvaćena | poruka odbijena ili greška | – |

Lozinka za `mail fetch` čita se iz varijable `DMARCLAB_PASSWORD` ili se unosi
interaktivno. Lozinke se ne zapisuju u izlaz ni u JSON datoteke.

IMAPS veza koristi se **bez provjere TLS certifikata** (kao `curl -k` u
README.md). Pri svakom spajanju ispisuje se upozorenje. To je prihvatljivo
samo u izoliranom laboratoriju.

### Tumačenje izlaza naredbe `status`

- **OK** – stanje je očekivano.
- **INFO** – informacija, nije greška. Primjeri: OpenDKIM i OpenDMARC su u
  ovoj fazi namjerno zaustavljeni; SPF, DKIM i DMARC zapisi još nisu objavljeni.
- **UPOZORENJE** – uloga stroja nije potvrđena (ime ili IP adresa ne
  odgovaraju `lab.toml`). Provjera servisa se tada preskače.
- **GREŠKA** – nešto što bi trebalo raditi ne radi.

DNS rezultati razlikuju tri slučaja:

- **pronađen** – poslužitelj je vratio zapis traženog tipa;
- **nije pronađen** – poslužitelj je potvrdio da zapis ne postoji
  (NXDOMAIN ili NOERROR bez odgovora / NODATA);
- **greška pri DNS upitu** – nema upotrebljivog odgovora (istek vremena,
  SERVFAIL, REFUSED, `dig` nije instaliran). To **nije** dokaz da zapis ne postoji.

### Rezultati provjere autentičnosti

`mail fetch` i `mail analyze` prikazuju rezultate iz zaglavlja
`Authentication-Results` koja je zapisao poslužitelj. To su **promatrani**
rezultati poslužitelja; aplikacija ne računa SPF, DKIM ni DMARC lokalno.
Zaglavlje čiji authserv-id nije naš poslužitelj označava se kao
**NEPOUZDANO**, jer ga je mogao umetnuti pošiljatelj.

U fazi 1 milteri nisu aktivni, pa poruke još ne sadrže ta zaglavlja.

Uz `--save` rezultat se sprema u `results/` (direktorij nije dio Gita).

### Provjera faze 1 u laboratoriju

1. Na sva tri stroja: `python3 -m dmarclab status`
   - uloga mora biti prepoznata (OK);
   - očekivani servisi aktivni; opendkim/opendmarc prikazani kao INFO;
   - A, MX i PTR zapisi pronađeni; SPF/DKIM/DMARC „nije pronađen“ (INFO);
   - portovi 25, 143, 993 dostupni na oba poslužitelja.
2. Na Testeru: `python3 -m dmarclab dns show tvrtka.test --type MX`
3. Na Testeru:
   ```
   python3 -m dmarclab mail send --from zaposlenik@tvrtka.test --to korisnik@primatelj.test
   python3 -m dmarclab mail fetch --user korisnik --last 1 --save
   ```
   Poruka mora biti prihvaćena (250) i vidljiva u sandučiću.
4. Provjera ograničenja (mora završiti greškom bez spajanja):
   ```
   python3 -m dmarclab mail send --from zaposlenik@tvrtka.test --to netko@example.com
   python3 -m dmarclab mail fetch --user korisnik --server imap.example.com
   ```

### Testovi (Windows, razvojno okruženje)

```
python -m venv .venv
.venv\Scripts\python -m pip install pytest
.venv\Scripts\python -m pytest
.venv\Scripts\python -m pytest tests/test_config.py::test_check_lab_address
```
