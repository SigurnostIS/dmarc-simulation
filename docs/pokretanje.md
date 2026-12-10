# Vodič za pokretanje laboratorija (za članove tima)

Ovaj vodič je ulazna točka za Člana 3 (testiranje) i Člana 4 (izvještaji).
Opisuje kako pokrenuti laboratorij, provjeriti ga i sigurno koristiti
postojeće alate. Detalji su u dokumentima:

| Dokument | Sadržaj |
|---|---|
| `README.md` | virtualni strojevi, mreža, korisnici i lozinke (Član 1) |
| [implementation.md](implementation.md) | implementacija SPF, DKIM i DMARC po fazama (Član 2) |
| [scenarios.md](scenarios.md) | scenariji napada S1–S8, izmjereni rezultati, testovi politika (Član 3) |
| [reporting.md](reporting.md) | MariaDB, uvoz HistoryFilea, XML izvještaji, dmarcian (Član 4) |

## Stanje projekta (10. 12. 2026.)

Implementacija je uglavnom završena. Završna validacija politika i
optimizacija još nisu napravljene.

**Dovršeno i stvarno testirano u laboratoriju:**
- **Laboratorijsko okruženje:** tri VM-a u izoliranoj mreži, DNS, Postfix i
  Dovecot (Član 1).
- **SPF:** zapis `v=spf1 ip4:192.168.50.10 -all` za `tvrtka.test`.
- **DKIM:** Sender potpisuje, a Receiver provjerava. Rezultat je
  `dkim=pass (2048-bit key; unprotected)`.
- **DMARC:** zapis
  `v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r`.
  OpenDMARC radi na Receiveru, a Postfix koristi milter lanac OpenDKIM →
  OpenDMARC.
- **Scenariji S1–S7** uz `p=none`, sa stvarnim rezultatima: vidi
  [scenarios.md](scenarios.md), „Izmjereni rezultati“.
- **R5:** baza `opendmarc`, uvoz 7 zapisa (serija `none-r-0`), XML izvještaj
  izrađen s `--test`, provjeren i ručno učitan u dmarcian. Vidi
  [reporting.md](reporting.md), „Izmjereni rezultati R5“.

**Još nije testirano:**
- **Politike:** DMARC politika `p=quarantine`, DMARC politika `p=reject` i
  ponavljanje napada (S1–S5, S7) nakon svake promjene politike.
- **Scenariji S7 i S8:**
  - S7 s dokumentiranim stanjem zaštite (`dkim configure --remove-ar`)
    prije i poslije;
  - S8 (strože usklađivanje `adkim=s; aspf=s`).
- **Serije izvještaja:** rotacija HistoryFilea između serija i izvještaji za
  `quarantine-r`, `reject-r` i `reject-s`.
- **Analiza:** usporedba rezultata prije i nakon optimizacije.
- **R6:** u `lab.toml` `opendmarc` je još u `services_inactive`. Zato
  `status` na Receiveru prikazuje OpenDMARC kao INFO („namjerno neaktivan“)
  iako je aktivan. To je poznato i nije greška laboratorija.

## 1. Uloge virtualnih strojeva

| VM | IP | Ime | Uloga | Što se ovdje pokreće |
|---|---|---|---|---|
| DMARC-Sender | 192.168.50.10 | `mail.tvrtka.test` | legitimni pošiljatelj domene `tvrtka.test`; OpenDKIM potpisuje | S1, S8; `dkim` naredbe za Sender |
| DMARC-Receiver | 192.168.50.20 | `mail.primatelj.test` | DNS (BIND), primatelj pošte, OpenDKIM provjera, OpenDMARC, MariaDB | DNS i DMARC naredbe, `dmarc db-setup/import/report`, logovi |
| DMARC-Tester | 192.168.50.30 | `tester.primatelj.test` | napadač i mjesto za provjere | S2–S7, `mail fetch`, `dns show` |

Svi alati odbijaju raditi izvan domena `tvrtka.test` i `primatelj.test` te
izvan mreže `192.168.50.0/24`. Scenariji provjeravaju i na kojem VM-u se
pokreću.

## 2. Pokretanje VM-ova i provjera izolirane mreže

Prema `README.md` (lozinke su samo tamo, ne prepisivati ih drugdje):
1. Svaki VM ima samo Adapter 1: Internal Network `DMARC-LAB`, kabel
   spojen. NAT i Bridged ne koriste se za testiranje.
2. Redoslijed pokretanja: Receiver, zatim Sender i Tester.
3. Kod projekta dolazi na VM-ove preko VirtualBox Shared Foldera. U našem
   laboratoriju montiran je kao `/mnt/dmarc`; zadano ga VirtualBox montira
   kao `/media/sf_<naziv>` (vidi [implementation.md](implementation.md)).
   Sve naredbe niže pokreću se iz te mape:
   ```
   cd /mnt/dmarc
   ```
4. Instalacija nije potrebna: koristi se samo Python 3.12 i standardna
   biblioteka. VM-ovi nemaju internet, pa `pip install` ne radi.

Provjera mreže (read-only, bez sudo):

| VM | Naredba | Očekivano |
|---|---|---|
| svaki | `hostname; ip -br addr; ip route` | ispravno ime i IP; nema zadanog gatewaya |
| Tester | `ping -c 2 192.168.50.10` i `ping -c 2 192.168.50.20` | 0 % gubitka |
| Tester | `dig @192.168.50.20 tvrtka.test MX +short` | MX zapis s `mail.tvrtka.test.` |
| Tester | `nc -vz mail.primatelj.test 25` | uspješno spajanje |

## 3. Osnovno stanje servisa

| Naredba | VM | sudo | Vrsta | Očekivano |
|---|---|---|---|---|
| `python3 -B -m dmarclab status` | svaki | ne | read-only | uloga prepoznata (OK); servisi iz `lab.toml` aktivni; portovi 25/143/993 dostupni; na Receiveru OpenDKIM 8891 i OpenDMARC 8893 slušaju (OpenDMARC servis je INFO, vidi R6) |
| `systemctl is-active postfix dovecot named mariadb opendkim opendmarc` | Receiver | ne | read-only | sve `active` |
| `systemctl is-active postfix dovecot opendkim` | Sender | ne | read-only | sve `active` |
| `postconf -h smtpd_milters` | Receiver | ne | read-only | `inet:127.0.0.1:8891, inet:127.0.0.1:8893` |
| `ss -ltn \| grep -E ':(8891\|8893\|3306) '` | Receiver | ne | read-only | tri porta slušaju na 127.0.0.1 |
| `sudo postqueue -p` | Receiver | da | read-only | prazan red (`Mail queue is empty`) |

Izlaz se samo ispisuje i nigdje se ne sprema.

## 4. Testovi projekta (na računalu domaćinu, ne na VM-u)

`pytest` nije instaliran na VM-ovima. Testovi se pokreću na računalu na
kojem je repozitorij, iz korijena repozitorija:

```
python -m venv .venv
.venv\Scripts\python -m pip install pytest        # Linux/macOS: .venv/bin/python
.venv\Scripts\python -m pytest
```

Očekivano na `main`/`feature/dmarc` (10. 12. 2026.): 443 prolaza i 2
preskočena testa u `tests/`. Preskaču se test POSIX dozvola i test
simboličke poveznice, koje Windows ne dopušta. Testovi ništa ne šalju i ne
spajaju se na VM-ove.

## 5. Scenariji napada: `attack_scenarios.py`

Svako pokretanje šalje **jednu** poruku na `korisnik@primatelj.test`.
Mijenja stanje sandučića, a uz `p=quarantine`/`p=reject` i Postfixova
reda. Zato se prije slanja provjeri koja je politika objavljena:
```
python3 -B -m dmarclab dns show _dmarc.tvrtka.test --type TXT
```

| Naredba | VM | sudo | Vrsta |
|---|---|---|---|
| `python3 -B attack_scenarios.py S1 --dry-run` | Sender | ne | samo priprema: sprema `.eml` i `.txt`, ne šalje |
| `python3 -B attack_scenarios.py S1` | Sender | ne | šalje jednu poruku |
| `python3 -B attack_scenarios.py S2` (isto S3, S6, S7) | Tester | ne | šalje jednu poruku |
| `python3 -B attack_scenarios.py S5 --source results/scenarios/s1-delivered.eml` (isto S4) | Tester | ne | šalje isporučenu S1 poruku (S5) ili je s izmijenjenim tijelom (S4); postupak za izvor je u [scenarios.md](scenarios.md) |

- **Rezultati:** `results/scenarios/<UTC vrijeme>-S<n>.eml` (točno poslani
  bajtovi) i `.txt` (omotnica, Message-ID, SMTP dijalog, hipoteza).
- **Hipoteza nije rezultat.** Pravi rezultat je ono što zapiše Receiver:
  - `Authentication-Results` u isporučenoj poruci;
  - `mail.log`;
  - hold red.

  Sve to opisano je u [scenarios.md](scenarios.md), „Dokazi s Receivera“.
- **Što je već izvedeno:** S1–S7 uz `p=none`. Izmjereni rezultati su u
  [scenarios.md](scenarios.md). Ponavljanje istih scenarija uz `p=none` ne
  donosi ništa novo.

## 6. Gdje su rezultati i logovi

| Što | Gdje | Napomena |
|---|---|---|
| Zapisi scenarija | `results/scenarios/` | `.eml` i `.txt`; ne brisati |
| `Authentication-Results` iz sandučića | `results/<vrijeme>_<korisnik>_uid<N>.json` | `mail fetch --save` |
| Arhiva HistoryFilea prije baze | `results/opendmarc-before-db.txt` | kopija `opendmarc.dat.OLD.6073` |
| XML izvještaji | `results/reports/<serija>/` | `dmarc report --copy-to` |
| Izvorni XML na Receiveru | `/var/lib/opendmarc/reports/<serija>/<UTC vrijeme>/` | root 700 |
| Arhive i popis uvezenih serija | `/var/lib/opendmarc/archive/` (`<serija>.dat`, `imported.txt`) | root 700 |
| Živi HistoryFile | `/var/lib/opendmarc/opendmarc.dat` | piše ga OpenDMARC; ne dirati |
| Logovi pošte | `/var/log/mail.log` (Receiver i Sender) | `sudo grep` |
| Sigurnosne kopije konfiguracija | `/home/vboxuser/DMARC_projekt/backups/<UTC vrijeme>/` | stvara ih svaka `--apply` naredba |

`results/` je izvan Gita: rezultati se dijele preko zajedničke mape, ne
preko repozitorija.

## 7. Provjera SPF, DKIM i DMARC konfiguracije

Sve naredbe u ovoj tablici su **read-only**. One koje inače mijenjaju
stanje ovdje se pokreću **bez `--apply`**: tada samo prikazuju stanje ili
planiranu izmjenu.

| Naredba | VM | sudo | Očekivano |
|---|---|---|---|
| `python3 -B -m dmarclab dns show tvrtka.test --type TXT` | bilo koji | ne | `v=spf1 ip4:192.168.50.10 -all` |
| `python3 -B -m dmarclab dns show mail._domainkey.tvrtka.test --type TXT` | bilo koji | ne | `v=DKIM1; k=rsa; p=…` |
| `python3 -B -m dmarclab dns show _dmarc.tvrtka.test --type TXT` | bilo koji | ne | trenutno `v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r` |
| `python3 -B -m dmarclab spf publish` | Receiver | ne | „Nema promjene: SPF zapis je već objavljen“ |
| `sudo python3 -B -m dmarclab dkim configure` | Sender ili Receiver | da | „Nema promjene“, `key OK` |
| `sudo python3 -B -m dmarclab dmarc configure` | Receiver | da | „Nema promjene: opendmarc je već konfiguriran, aktivan, omogućen i sluša“ |
| `python3 -B -m dmarclab postfix milter` | Sender ili Receiver | ne | bez izmjene; na Receiveru 8891 pa 8893 |
| `python3 -B -m dmarclab mail fetch --user korisnik --last 3 --save` | Tester | ne | ispis `Authentication-Results` koje je zapisao Receiver; JSON u `results/`; lozinka iz README-a unosi se interaktivno |
| `python3 -B -m dmarclab mail analyze results/scenarios/<datoteka>.eml` | bilo koji | ne | analiza spremljene poruke |

**Mijenjaju konfiguraciju i ne pokreću se bez dogovora:**
- `dmarc publish --policy … --apply` (promjena politike je dio testova
  politika, vidi [scenarios.md](scenarios.md));
- `dkim configure --remove-ar --apply`;
- svaka druga naredba s `--apply`.

Svaka od njih prije izmjene prikazuje diff, traži potvrdu `[y/N]` i radi
sigurnosnu kopiju.

## 8. DMARC izvještaji: sigurno, bez ponavljanja uvoza

> **Ne pokretati `opendmarc-importstats`, ni s `--help`.** Ta skripta
> paketa nema opciju za pomoć: odmah preimenuje živi HistoryFile u
> `opendmarc.dat.OLD.<pid>`, uvozi ga i **nakon uspješnog uvoza ga
> obriše**. Za uvoz se koristi isključivo `dmarc import`.

Prvo provjera stanja (read-only, Receiver, sudo):

```
sudo ls -l /var/lib/opendmarc/ /var/lib/opendmarc/archive/
sudo cat /var/lib/opendmarc/archive/imported.txt      # već uvezene serije (none-r-0)
sudo ls -lR /var/lib/opendmarc/reports/
```

| Naredba | VM | sudo | Vrsta | Očekivano sada |
|---|---|---|---|---|
| `sudo python3 -B -m dmarclab dmarc db-setup` | Receiver | da | read-only | greška „baza opendmarc i korisnik opendmarc već postoji“: baza je već postavljena, **ne pokretati `--apply`** |
| `sudo python3 -B -m dmarclab dmarc import <arhiva> --series <nova-serija>` | Receiver | da | read-only provjera | prikaz arhive, SHA-256 i oznaka; odbija arhivu ili seriju koja je već uvezena |
| isto s `--apply` | Receiver | da | **mijenja bazu** | samo za novu arhivu i novu seriju; izvornik ostaje netaknut |
| `sudo python3 -B -m dmarclab dmarc report --series <serija> --interval <s>` | Receiver | da | read-only | broj i raspon poruka u bazi, zahtjevi za izvještaj, naredba koja bi se pokrenula |
| isto s `--apply --copy-to /mnt/dmarc/results/reports/<serija>` | Receiver | da | izrađuje XML u **novoj** mapi, ne šalje e-poštu | XML provjeren i kopiran; postojeće datoteke se nikad ne prepisuju |

- **Serija `none-r-0` je već uvezena i izvještena.** Njezin ponovni uvoz
  naredba odbija.
- **Izvještaji se ne brišu.** Svako pokretanje `dmarc report` radi u novoj
  mapi, a `--copy-to` odbija postojeće datoteke.
- **Ručni upload u dmarcian** (samo provjereni XML iz `results/reports/`) i
  tumačenje njegovih prikaza opisani su u [reporting.md](reporting.md).
  Klasifikacija dmarciana nije rezultat pojedinog scenarija.
- **Prije sljedeće serije** treba izmjeriti rotaciju HistoryFilea (vidi
  [reporting.md](reporting.md), „Buduće serije“). dmarclab to namjerno još
  ne radi automatski.
