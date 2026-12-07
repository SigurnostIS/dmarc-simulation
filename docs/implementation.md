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
