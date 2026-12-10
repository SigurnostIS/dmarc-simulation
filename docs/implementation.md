# DMARC laboratorij – implementacija (Član 2)

Ovaj dokument opisuje Python CLI aplikaciju `dmarclab` i postupak provjere
svake faze u laboratoriju DMARC-LAB. Praktične upute za pokretanje i
trenutačno stanje projekta za ostale članove tima su u
[pokretanje.md](pokretanje.md).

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
| `dmarclab/dkim.py` | DKIM ključ i `opendkim.conf` (faza 3) |
| `dmarclab/dmarc.py` | `opendmarc.conf`, provjere i primjena (faza 4) |
| `dmarclab/postfix.py` | Postfix milteri (faze 3 i 4) |
| `dmarclab/reports.py` | MariaDB baza, uvoz HistoryFilea i XML izvještaji preko alata paketa OpenDMARC (faza 4, R5) |
| `dmarclab/__main__.py` | naredbeni redak |
| `attack_scenarios.py` | kontrolirani scenariji napada S1–S8 (faza 4) |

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
- **INFO** – informacija, nije greška. Primjeri: OpenDMARC je u ovoj fazi
  namjerno zaustavljen (do faze 4); SPF, DKIM i DMARC zapisi još nisu objavljeni.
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

## Faza 2 – SPF zapis za tvrtka.test

Cilj faze je objaviti SPF zapis

```
v=spf1 ip4:192.168.50.10 -all
```

u zoni `tvrtka.test` na Receiveru. Zapis kaže da poštu za `tvrtka.test` smije
slati samo DMARC-Sender (`192.168.50.10`); svi ostali pošiljatelji ne prolaze
SPF (`-all`).

Aplikacija samo sastavlja i objavljuje DNS zapis. SPF ne provjerava sama:
provjeru dolazne pošte provodit će OpenDMARC u fazi 4.

### Kako se zona mijenja

- Mijenja se isključivo datoteka iz `[zones]` u `lab.toml`
  (`/etc/bind/db.tvrtka.test`).
- Zapis se upisuje u označeni blok na kraju datoteke:
  ```
  ; BEGIN dmarclab spf (managed by dmarclab, do not edit by hand)
  @ IN TXT "v=spf1 ip4:192.168.50.10 -all"
  ; END dmarclab spf
  ```
- Zapisi Člana 1 ostaju nepromijenjeni. Osim bloka mijenja se samo serijski
  broj u SOA zapisu (oblik `GGGGMMDDnn`, uvijek veći od trenutnog).
- Ponovno pokretanje s istim zapisom ne mijenja ništa (nema novog serijskog
  broja ni ponovnog učitavanja).
- Izmjena se odbija ako zona koristi `$ORIGIN` ili `$INCLUDE`, ako `v=spf1`
  zapis već postoji izvan bloka, ako su oznake bloka oštećene ili ako postoji
  datoteka `db.tvrtka.test.jnl` (dinamička ažuriranja).

### Preduvjeti na Receiveru

Prije prve primjene napraviti snapshot Receivera i provjeriti:

```
sudo rndc status
named-checkzone tvrtka.test /etc/bind/db.tvrtka.test
```

`rndc status` mora prikazati stanje poslužitelja bez greške, a
`named-checkzone` mora završiti s `OK`.

### Probni prikaz (dry-run)

Na Receiveru, iz direktorija dijeljene mape:

```
python3 -B -m dmarclab spf publish
```

Naredba provjerava da se izvodi na Receiveru, prikazuje putanju zone, SPF
zapis i razliku (diff), provjerava novu zonu s `named-checkzone` u privremenoj
datoteci i završava porukom „Probni prikaz (dry-run): ništa nije promijenjeno“.

### Primjena

```
sudo python3 -B -m dmarclab spf publish --apply
```

Redoslijed koraka:

1. provjera identiteta (ime računala i IP adresa moraju odgovarati Receiveru);
2. provjera nove zone u privremenoj datoteci;
3. potvrda `[y/N]` (prihvaća se `y`, `yes`, `d` ili `da`);
4. sigurnosna kopija u
   `/home/vboxuser/DMARC_projekt/backups/<UTC vrijeme>/db.tvrtka.test`;
5. upis nove zone u postojeću datoteku (vlasnik i dozvole ostaju isti);
6. `named-checkzone` nad stvarnom datotekom;
7. `rndc reload tvrtka.test`;
8. provjera da DNS poslužitelj vraća novi serijski broj i SPF zapis.

Opcija `-B` sprječava da Python kao root stvara `__pycache__` direktorije u
dijeljenoj mapi.

### Ako izmjena ne uspije

Ako bilo koji od koraka 5–8 ne uspije, aplikacija automatski vraća izvornu
zonu iz sigurnosne kopije, ponovno učitava zonu i ispisuje poruku
„Izmjena nije uspjela, izvorna zona vraćena je iz …“ s razlogom.

Ako ne uspije ni vraćanje (poruka „VRAĆANJE NIJE USPJELO“), zonu treba vratiti
ručno iz navedene sigurnosne kopije:

```
sudo cp <sigurnosna kopija> /etc/bind/db.tvrtka.test
sudo rndc reload tvrtka.test
```

### Provjera faze 2 u laboratoriju

1. Receiver: `python3 -B -m dmarclab spf publish` – prikazuje diff i ništa ne
   mijenja.
2. Receiver: `sudo python3 -B -m dmarclab spf publish --apply` – nakon potvrde
   ispisuje novi serijski broj i putanju sigurnosne kopije.
3. Tester:
   ```
   python3 -m dmarclab dns show tvrtka.test --type TXT
   python3 -m dmarclab status
   ```
   TXT zapis mora biti `v=spf1 ip4:192.168.50.10 -all`, a u `status` ispisu
   redak „DNS SPF“ mora biti OK.
4. Receiver: ponovno `python3 -B -m dmarclab spf publish` – poruka
   „Nema promjene“.
5. Tester ili Sender: `python3 -B -m dmarclab spf publish` – mora biti odbijeno
   jer stroj nije Receiver.
6. Tester: `dns show tvrtka.test --type MX` i `dns show mail.tvrtka.test` –
   postojeći zapisi su nepromijenjeni.

Napomena: nakon objave, poruke koje Tester šalje s adresom omotnice u domeni
`tvrtka.test` neće proći SPF, jer Tester nije ovlašteni pošiljatelj. To je
očekivani scenarij lažiranja. SPF se stvarno primjenjuje na dolaznu poštu tek
kada OpenDMARC postane aktivan (faza 4).

Jedinični testovi (Windows): `python -m pytest` – 56 prolaza.

## Faza 3 – DKIM (Sender potpisuje, Receiver provjerava)

DKIM potpis stvara i provjerava **OpenDKIM**; aplikacija ne potpisuje i ne
provjerava poruke. Ona stvara ključ alatom `opendkim-genkey`, prenosi **samo
javni** ključ u DNS, podešava `opendkim.conf` i povezuje Postfix s OpenDKIM-om.

| | Sender (`mail.tvrtka.test`) | Receiver (`mail.primatelj.test`) |
|---|---|---|
| Uloga OpenDKIM-a | `Mode s` – samo potpisuje | `Mode v` – samo provjerava |
| Ključ | `/etc/dkimkeys/mail.private` (2048-bitni RSA, `opendkim:opendkim`, 600) | nema ključa |
| Socket | `inet:8891@127.0.0.1` | `inet:8891@127.0.0.1` |
| Postfix | `smtpd_milters` i `non_smtpd_milters`, `mynetworks` + `192.168.50.10/32` | `smtpd_milters` |

Javni ključ objavljuje se kao `mail._domainkey.tvrtka.test`
(`v=DKIM1; h=sha256; k=rsa; p=…`, podijeljen u dva niza po najviše 255 znakova).

### Odluke (odobrene prije implementacije)

- **A – samo Sender šalje legitimnu poštu.** OpenDKIM potpisuje samo poštu
  predanu na samom Senderu (`InternalHosts 127.0.0.1,192.168.50.10`), a
  Postfix na Senderu prosljeđuje samo za sebe (`mynetworks` dobiva
  `192.168.50.10/32`). Tester ostaje nepouzdan klijent.
- **B – `milter_default_action` ostaje `tempfail`.** Ako OpenDKIM ne radi,
  pošta čeka u redu i ponovno se pokušava; ne prolazi bez provjere.
- **C – `TrustAnchorFile` je zakomentiran na obje VM-ice.** OpenDKIM je
  preveden s ugrađenim DNS razrješivačem (`USE_UNBOUND`) koji s tim
  sidrom provjerava DNSSEC lanac od korijenskih poslužitelja. Izolirani
  laboratorij nema DNSSEC ni pristup korijenu, pa bi odgovori mogli biti
  odbačeni. Zato je dodan i `Nameservers 192.168.50.20`.
- **C2 – `ResolverConfiguration /etc/opendkim-unbound.conf`** (dodano nakon
  provjere u laboratoriju). Unbound ima ugrađenu lokalnu zonu `test.`
  (RFC 6761). Za svako ime ispod `.test` sam odgovara NXDOMAIN i upit ne
  šalje BIND-u, pa je `opendkim-testkey` javljao „record not found“ iako je
  `dig @192.168.50.20` vraćao zapis. `Nameservers` samo dodaje BIND kao
  prosljeđivač (uz `127.0.0.53` iz `/etc/resolv.conf`) i to ne mijenja, jer
  se lokalne zone obrađuju prije prosljeđivanja. Datoteka
  `/etc/opendkim-unbound.conf` isključuje samo tu ugrađenu zonu:
  ```
  server:
      local-zone: "test." nodefault
  ```
  Nije potreban nijedan novi paket, a BIND, ključevi i DNS zapis se ne
  mijenjaju. Rješenje je prvo ručno potvrđeno na obje VM-ice (`key OK`,
  `dkim=pass (2048-bit key; unprotected)`).
- **D – socket `inet:8891@127.0.0.1`.** Postfixovi procesi `smtpd` i `cleanup`
  rade u chrootu `/var/spool/postfix` i ne vide zadani socket
  `/run/opendkim/opendkim.sock`. TCP veza na loopback ne treba dodatne
  direktorije ni grupe i dostupna je samo s istog stroja.

Receiver dodatno dobiva `AuthservID mail.primatelj.test`, pa naredba
`mail fetch` njegove rezultate prikazuje kao `[pouzdano]`.

### Kako se konfiguracija mijenja

- `opendkim.conf`: opcije koje već postoje (`Socket`) mijenjaju se na
  mjestu, `TrustAnchorFile` se zakomentira uz napomenu, a nove opcije
  dodaju se u blok `# BEGIN dmarclab dkim` / `# END dmarclab dkim`. Opcija
  koja je postavljena više puta odbija se. Blok se uvijek ispisuje istim
  redom, s `ResolverConfiguration` kao zadnjim retkom. Zato ručno upisan
  redak `ResolverConfiguration /etc/opendkim-unbound.conf` na kraju bloka
  ne daje razliku; na drugom mjestu u bloku razlika samo premješta redak,
  što je bezopasno. Ista opcija izvan bloka mijenja se na mjestu.
- `/etc/opendkim-unbound.conf`: ako ne postoji, stvara se (`root:root`, 644,
  nikad preko postojeće datoteke). Ručno upisan
  `local-zone: "test." nodefault` u odjeljku `server:` prihvaća se bez
  izmjene; inače se postavka dodaje u blok `# BEGIN dmarclab dkim`. Drugi tip
  zone `test.`, postavka u drugom odjeljku ili udvostručena postavka odbijaju
  se uz poruku da se datoteka uredi ručno.
- Odbija se i `local-zone: "test." transparent`, iako bi vjerojatno također
  pustio upite prema BIND-u: u laboratoriju je provjeren samo `nodefault`,
  a `transparent` ima drugačije značenje (lokalni podaci, ako ih netko doda,
  imaju prednost pred BIND-om). Alat zato prihvaća samo jednu, provjerenu
  postavku.
- Postojeća Unbound datoteka određuje kako OpenDKIM traži ključeve, pa mora
  biti obična datoteka (ne simbolička veza) u vlasništvu korisnika root, u
  koju ne smiju pisati grupa ni ostali, a korisnik `opendkim` mora je moći
  čitati (čitljiva svima ili primarnoj grupi korisnika `opendkim`). Inače
  `dkim configure` odbija rad, i u probnom prikazu i kad inače ne bi bilo
  promjene, te ispisuje što ne valja i naredbu za ručni popravak, npr.
  `sudo chown root:root /etc/opendkim-unbound.conf && sudo chmod 644 /etc/opendkim-unbound.conf`.
  Alat takvu datoteku nikad ne mijenja sam. Gleda samo vlasnika i dozvole,
  ne sadržaj.
- Prije upisa OpenDKIM sam provjerava novu konfiguraciju: `opendkim -n` i
  `opendkim-testkey -x` nad privremenim kopijama obje datoteke. Privremena
  mapa ima dozvole 755, a datoteke 644, jer OpenDKIM može prijeći na
  korisnika `opendkim` (`UserID`). Obje provjere koriste istu pomoćnu
  funkciju, pa se dozvole ne mogu razići. U kopijama nema tajni, samo
  putanja ključa.
- `opendkim-testkey` pokreće se kao root. Uspjeh dokazuje da OpenDKIM-ov
  razrješivač s tom konfiguracijom vidi ključ, ali ne i da sam servis
  (nakon prelaska na korisnika `opendkim`) radi ispravno. **Konačni dokaz je
  stvarna poruka:** zaglavlje `Authentication-Results` koje upisuje Receiver
  mora sadržavati `dkim=pass … header.d=tvrtka.test` (korak 7 provjere u
  laboratoriju).
- `main.cf` se ne uređuje kao tekst: nova datoteka nastaje naredbom
  `postconf -e` nad privremenom kopijom, prikazuje se kao diff i tek se tada
  zapisuje. Postojeći tuđi milteri nikad se ne zamjenjuju.
- Postojeći ključ nikad se ne prepisuje (rotacija ključa nije podržana).
- Ponovno pokretanje bilo koje naredbe bez promjena javlja „Nema promjene“.

### Privatni ključ

- Nastaje izravno u `/etc/dkimkeys` na Senderu (privremena podmapa, provjera,
  vlasnik `opendkim`, dozvole 600, premještanje bez prepisivanja).
- Aplikacija ga nikad ne čita, ne ispisuje, ne kopira i ne zapisuje u log;
  provjerava samo vlasnika i dozvole.
- U zajedničku mapu ide samo javni zapis (`dkim export`). Naredba
  `dkim publish` odbija datoteku u kojoj prepozna privatni ključ.

### Redoslijed naredbi

Sve naredbe pokreću se iz zajedničke mape (`cd /mnt/dmarc`). Naredbe bez
`--apply` samo prikazuju izmjenu. `dkim keygen`, `dkim export` i
`dkim configure` uvijek trebaju `sudo` jer čitaju `/etc/dkimkeys` ili
upravljaju servisom.

1. **Sender** – ključ:
   ```
   sudo python3 -B -m dmarclab dkim keygen
   sudo python3 -B -m dmarclab dkim keygen --apply
   ```
2. **Sender** – javni zapis u zajedničku mapu
   (`results/dkim-mail.tvrtka.test.txt`):
   ```
   sudo python3 -B -m dmarclab dkim export
   ```
3. **Receiver** – objava u DNS-u (isti tijek kao SPF u fazi 2: diff,
   `named-checkzone`, potvrda, sigurnosna kopija, `rndc reload`, provjera,
   vraćanje pri grešci):
   ```
   python3 -B -m dmarclab dkim publish --file results/dkim-mail.tvrtka.test.txt
   sudo python3 -B -m dmarclab dkim publish --file results/dkim-mail.tvrtka.test.txt --apply
   ```
4. **Receiver** – OpenDKIM pa Postfix:
   ```
   sudo python3 -B -m dmarclab dkim configure
   sudo python3 -B -m dmarclab dkim configure --apply
   python3 -B -m dmarclab postfix milter
   sudo python3 -B -m dmarclab postfix milter --apply
   ```
5. **Sender** – OpenDKIM pa Postfix (iste naredbe kao u koraku 4).
   `dkim configure` na Senderu odbija rad dok isti javni ključ nije
   objavljen u DNS-u, pa se ništa ne potpisuje prije nego što se može provjeriti.
   Na obje VM-ice odbija rad i ako `opendkim-testkey` s novom konfiguracijom
   ne može dohvatiti ključ (Python upit izravno BIND-u ne vidi probleme u
   OpenDKIM-ovu razrješivaču). Na Senderu `opendkim-testkey` dobiva i `-k`
   (privatni ključ čita OpenDKIM, ne aplikacija); na Receiveru, koji nema
   ključ, provjerava samo zapis.

`postfix milter --apply` odbija rad ako OpenDKIM ne sluša na
`127.0.0.1:8891`, jer bi uz `tempfail` Postfix zadržavao svu poštu.

### Primjena i vraćanje

- `dkim configure --apply`: sigurnosna kopija `opendkim.conf` (i
  `opendkim-unbound.conf`, ako postoji i mijenja se; obje u istoj mapi) →
  upis ili stvaranje Unbound datoteke → upis `opendkim.conf` → `opendkim -n`
  → `systemctl enable` i `restart opendkim` → čekanje da OpenDKIM sluša na
  `127.0.0.1:8891` → `opendkim-testkey -x /etc/opendkim.conf`. Pri bilo kojoj
  grešci vraćaju se izvorne datoteke i stanje servisa zabilježeno prije
  izmjene: servis koji je bio aktivan ponovno se pokreće sa starom
  konfiguracijom, a zaustavljeni se zaustavlja (isto vrijedi za
  omogućen/onemogućen). Prije faze 3 `opendkim` je bio zaustavljen i
  onemogućen; od laboratorijske provjere faze 3 aktivan je i omogućen na
  Senderu i Receiveru.
- Unbound datoteku koju je stvorio upravo taj postupak vraćanje briše, ali
  samo ako je to još ista datoteka (isti inode i nepromijenjen sadržaj).
  Datoteka koja je postojala prije, ili koju je netko u međuvremenu
  promijenio, nikad se ne briše; u drugom slučaju javlja se
  „VRAĆANJE NIJE USPJELO“. Svi koraci vraćanja pokušavaju se i kad jedan ne
  uspije, a poruka iza „Ručno:“ navodi samo ono što je stvarno ostalo:
  datoteku koju treba vratiti iz sigurnosne kopije, novostvorenu datoteku
  koju treba pregledati (za nju kopije nema) ili stanje servisa.
- `postfix milter --apply`: sigurnosna kopija `main.cf` → upis →
  `postfix check` → `postfix reload` → provjera vrijednosti s `postconf`. Pri
  grešci se vraća izvorni `main.cf` i ponovno se učitava Postfix.
- Sigurnosne kopije: `/home/vboxuser/DMARC_projekt/backups/<UTC vrijeme>/`.
- Ako ne uspije ni vraćanje („VRAĆANJE NIJE USPJELO“), datoteku treba ručno
  vratiti iz navedene kopije:
  ```
  sudo cp <sigurnosna kopija> /etc/opendkim.conf && sudo systemctl restart opendkim
  sudo cp <sigurnosna kopija> /etc/opendkim-unbound.conf && sudo systemctl restart opendkim
  sudo cp <sigurnosna kopija> /etc/postfix/main.cf && sudo postfix reload
  ```

### Poznata ograničenja

- **Prekid (Ctrl+C) tijekom `--apply`** ne pokreće vraćanje. Novostvorena
  Unbound datoteka koja se upravo upisuje uklanja se, ali već upisane
  datoteke i stanje servisa ostaju kakvi jesu. Tada treba postupiti kao kod
  „VRAĆANJE NIJE USPJELO“: vratiti datoteke iz sigurnosne kopije (najnovija
  mapa u `/home/vboxuser/DMARC_projekt/backups/`; putanja se pri prekidu ne
  ispisuje) i provjeriti `systemctl status opendkim`. Najdulje se čeka na
  `systemctl` (do 60 s), `opendkim-testkey` (do 30 s) i milter (do oko 20 s).
- **Promjena datoteke dok alat čeka potvrdu.** Nova konfiguracija izračunava
  se prije pitanja „Primijeniti konfiguraciju i (ponovno) pokrenuti
  opendkim?“. Ako netko u međuvremenu ručno promijeni
  `opendkim.conf` ili Unbound datoteku, upisuje se plan izračunat iz stare
  verzije. Sigurnosna kopija nastaje tek pri primjeni, pa sadrži tu noviju
  verziju i ništa se ne gubi, ali je izmjenu tada potrebno ponoviti.
  Datoteke ne treba uređivati dok alat čeka potvrdu. Ako se Unbound
  datoteka u međuvremenu pojavi, stvaranje se odbija, ta se datoteka ne dira,
  a ostalo se vraća u prethodno stanje.

### Stanje

`status` na Senderu i Receiveru prikazuje redak „OpenDKIM“ (sluša li milter
na `127.0.0.1:8891`). Nakon provjere faze 3 u laboratoriju `opendkim` je u
`lab.toml` naveden u `services_active` (Sender i Receiver), pa je taj redak
OK ili GREŠKA, a servis mora biti aktivan. Da je naveden kao neaktivan,
redak bi bio samo INFO.

### Provjera faze 3 u laboratoriju

Prije prve primjene napraviti snapshot Sendera i Receivera. Rezultate (izlaze
naredbi, zaglavlja poruka) spremati u `results/`.

1. Svaka naredba prvo bez `--apply`: prikazuje izmjenu i ništa ne mijenja.
2. **Sender:** `sudo python3 -B -m dmarclab dkim keygen --apply`, zatim
   `sudo ls -l /etc/dkimkeys` – `mail.private` mora biti
   `-rw------- opendkim opendkim`. Ponovno pokretanje mora javiti
   „Nema promjene“, a ključ ostaje isti.
3. **Sender:** `sudo python3 -B -m dmarclab dkim export`.
   **Receiver:** `dkim publish --file … --apply`.
   **Tester:** `python3 -B -m dmarclab dns show mail._domainkey.tvrtka.test --type TXT`
   mora vratiti `v=DKIM1; h=sha256; k=rsa; p=…`.
4. **Sender** – provjera ključa bez aplikacije (ručno):
   ```
   sudo opendkim-testkey -x /etc/opendkim.conf -d tvrtka.test -s mail -k /etc/dkimkeys/mail.private -vvv; echo "exit=$?"
   sudo openssl pkey -in /etc/dkimkeys/mail.private -pubout -outform DER | base64 -w0
   ```
   `-x` je obavezan: bez njega `opendkim-testkey` ne čita `Nameservers` ni
   `ResolverConfiguration` i ne razrješava kao servis. Ova ručna provjera ima
   smisla tek kad su `ResolverConfiguration` i `/etc/opendkim-unbound.conf`
   na mjestu (korak 5); `dkim configure` istu provjeru već prije toga radi
   nad novom konfiguracijom. Prva naredba mora javiti „key OK“ i `exit=0`
   („key not secure“ znači da je zapis pronađen, ali nije zaštićen
   DNSSEC-om, što je ovdje očekivano). „record not found“ znači da OpenDKIM
   zapis uopće nije dobio (vidi „Ako OpenDKIM ne vidi ključ“). Izlaz druge
   naredbe mora biti jednak vrijednosti `p=` iz koraka 3.
5. **Receiver, pa Sender:** `dkim configure --apply` i
   `postfix milter --apply`. Zatim `sudo postfix check` (bez upozorenja),
   `systemctl is-active opendkim` (`active`), `systemctl is-enabled opendkim`
   (`enabled`) i `python3 -B -m dmarclab status` (redak „OpenDKIM“: sluša).
   `dkim configure` mora ispisati „opendkim-testkey … key OK“, a
   `stat -c '%U:%G %a' /etc/opendkim-unbound.conf` mora dati `root:root 644`
   (ako `dkim configure` javi da datoteka „nije sigurna za OpenDKIM“,
   popraviti je ispisanom naredbom pa ponoviti).
   Na VM-icama na kojima je rješenje već upisano ručno, probni prikaz mora
   javiti „Nema promjene“ (ili samo pokretanje servisa, ako ne radi).
6. **Potpisivanje** – na Senderu:
   ```
   python3 -B -m dmarclab mail send --from zaposlenik@tvrtka.test --to korisnik@primatelj.test --server mail.tvrtka.test --subject "DKIM legitimna"
   sudo journalctl -u opendkim -n 20 --no-pager
   ```
   U zapisniku mora biti „DKIM-Signature field added“, a poruka u
   `korisnik` Maildiru na Receiveru mora imati
   `DKIM-Signature: … d=tvrtka.test; s=mail; a=rsa-sha256`.
7. **Provjera potpisa** – na Testeru:
   `python3 -B -m dmarclab mail fetch --user korisnik --last 1` mora pokazati
   `[pouzdano]` i `dkim=pass header.d=tvrtka.test`. To je konačni dokaz da
   DKIM radi: rezultat upisuje sam Receiver, a `opendkim-testkey` iz koraka
   4 i 5 provjerava samo dohvat ključa.
8. **Negativni slučajevi:**
   - poruku iz koraka 6 spremiti kao `.eml`, promijeniti joj `Subject` i
     poslati s Testera izravno Receiveru
     (`swaks --server mail.primatelj.test --from zaposlenik@tvrtka.test --to korisnik@primatelj.test --data izmijenjena.eml`)
     – rezultat mora biti `dkim=fail`;
   - lažnu poruku bez potpisa poslati s Testera izravno Receiveru
     (`mail send --from direktor@tvrtka.test --to korisnik@primatelj.test`)
     – rezultat mora biti `dkim=none`;
   - slanje s Testera preko Sendera prema `primatelj.test`
     (`--server mail.tvrtka.test`) mora biti odbijeno („Relay access denied“).
9. **Vraćanje** (na snapshotu): izazvati grešku pri primjeni (npr. privremeno
   zaustaviti BIND prije `dkim publish --apply` ili pokvariti kopiju za
   `opendkim -n`) – aplikacija mora vratiti izvornu datoteku, a `opendkim`
   njegovo prethodno stanje.
10. **Idempotentnost:** ponovno pokretanje svih naredbi mora javiti
    „Nema promjene“.

### Ako OpenDKIM ne vidi ključ

Simptom: `opendkim-testkey -x /etc/opendkim.conf …` javlja
„record not found“, a `dig @192.168.50.20 mail._domainkey.tvrtka.test TXT`
vraća zapis. Ključevi i DNS zapis tada su ispravni i **ne treba** ih
mijenjati ni stvarati nove, niti instalirati pakete. Treba provjeriti:
```
sudo grep -n ResolverConfiguration /etc/opendkim.conf
cat /etc/opendkim-unbound.conf
```
Mora postojati `ResolverConfiguration /etc/opendkim-unbound.conf`, a
datoteka mora sadržavati `local-zone: "test." nodefault` u odjeljku
`server:`. Ako nešto nedostaje, `sudo python3 -B -m dmarclab dkim configure`
prikazuje što će dodati. Ne uklanjati tu konfiguraciju: bez nje provjera
DKIM-a na Receiveru, `opendkim-testkey` i `dkim configure` opet ne vide
ključ (potpisivanje samo po sebi ne treba DNS).

Nakon uspješne provjere u laboratoriju (`key OK` i `dkim=pass` na oba VM-a,
smoke-test dozvola privremenih datoteka 755/644 prošao na Linuxu) `opendkim` je
u `lab.toml` premješten iz `services_inactive` u `services_active` (Sender i
Receiver). OpenDMARC ostaje u `services_inactive` do faze 4.

Jedinični testovi (Windows): `python -m pytest` – 206 prolaza, 1 preskočen
(provjera POSIX dozvola, koja se na Windowsu ne može izvesti). Testovi koji
provjeravaju stvarne dozvole datoteka (755/644, umask) izvršavaju se u
potpunosti samo na Linuxu; na VM-u ih pokreće
`python3 -B -m pytest tests/test_dkim.py tests/test_system.py`, ako je
pytest ondje dostupan.

## Faza 4 – DMARC, OpenDMARC, napadi i izvještaji

Faza 4 uvodi DMARC zapis za `tvrtka.test`, OpenDMARC na Receiveru, lanac
miltera OpenDKIM → OpenDMARC u Postfixu, zaštitu od podmetnutih
`Authentication-Results` zaglavlja, skriptu sa scenarijima napada i postupak
za agregatne izvještaje. Aplikacija ni ovdje ne računa DMARC sama: zapis
objavljuje, OpenDMARC konfigurira i pokreće, a ocjenu svake poruke daje
OpenDMARC na Receiveru.

**Stanje (10. 12. 2026.):** implementirano i jedinično testirano. Koraci
R1–R5 izvedeni su na Receiveru uz `p=none`. Testovi politika `quarantine`
i `reject`, S8 te usporedba prije i poslije optimizacije još nisu
izvedeni. Tvrdnje o ponašanju poslužitelja koje nisu u stupcu „Stanje u
laboratoriju“ ostaju očekivanja dok ih ne potvrdi laboratorijski test.

| Korak | Što | Naredba / datoteka | Stanje u laboratoriju |
|---|---|---|---|
| R1 | DMARC zapis `_dmarc.tvrtka.test` | `dmarc publish` | objavljen `p=none; adkim=r; aspf=r` |
| R2 | OpenDMARC (`/etc/opendmarc.conf`, servis, port 8893) | `dmarc configure` | aktivan, omogućen, sluša na 8893 |
| R3 | Postfix na Receiveru: OpenDKIM pa OpenDMARC | `postfix milter` | `inet:127.0.0.1:8891, inet:127.0.0.1:8893` |
| R3b | OpenDKIM uklanja lažna `Authentication-Results` (S7) | `dkim configure --remove-ar` | S7 poslan dvaput, oba puta DMARC fail; stanje zaštite pri slanju nije zabilježeno (vidi [scenarios.md](scenarios.md)) |
| R4 | Scenariji napada S1–S8 | `attack_scenarios.py`, [scenarios.md](scenarios.md) | S1–S7 izvedeni uz `p=none`; S8 i testovi politika nisu |
| R5 | MariaDB, uvoz HistoryFilea, XML izvještaji bez slanja, dmarcian | `dmarc db-setup`, `dmarc import`, `dmarc report`, [reporting.md](reporting.md) | izvedeno za seriju `none-r-0`: 7 zapisa, XML provjeren i učitan u dmarcian |
| R6 | `opendmarc` u `services_active` u `lab.toml` | `lab.toml` | **nije napravljeno**; `status` zato OpenDMARC prikazuje kao INFO |

### DMARC zapis

Početni zapis (`_dmarc.tvrtka.test`):

```
v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r
```

- `p=` je politika: `none` (samo promatranje), `quarantine` ili `reject`.
- `adkim=` i `aspf=` su usklađivanje DKIM-a i SPF-a s domenom iz `From:`:
  `r` (relaxed) ili `s` (strict). Opcija `--alignment` postavlja oba.
- `rua=` je uvijek `reports@<domena Sendera>`. Taj korisnik mora postojati u
  `lab.toml`, pa agregatni izvještaji ne mogu otići izvan laboratorija.
- Druge vrijednosti (npr. `pct`, `ruf`, druga adresa) naredba ne prihvaća.

Objava koristi isti postupak kao SPF u fazi 2 (diff, `named-checkzone` u
privremenoj datoteci, potvrda, sigurnosna kopija, upis, `rndc reload`,
provjera da BIND poslužuje novi serijski broj i zapis, vraćanje pri grešci).
Zapis je u vlastitom bloku:

```
; BEGIN dmarclab dmarc (managed by dmarclab, do not edit by hand)
_dmarc IN TXT "v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r"
; END dmarclab dmarc
```

Promjena politike zamjenjuje taj blok i povećava serijski broj. Ista
politika ponovno ne mijenja ništa. `v=DMARC1` zapis izvan bloka se odbija.

Na Receiveru, iz zajedničke mape:

```
python3 -B -m dmarclab dmarc publish --policy none                      # probni prikaz
sudo python3 -B -m dmarclab dmarc publish --policy none --apply         # objava
sudo python3 -B -m dmarclab dmarc publish --policy quarantine --apply   # promjena politike
sudo python3 -B -m dmarclab dmarc publish --policy reject --alignment s --apply
```

`--policy` je obavezan, pa se politika nikad ne mijenja slučajno. Bez
`--alignment` vrijedi `r`: pri prelasku na strogo usklađivanje treba svaki
put navesti `--alignment s` (diff prije potvrde pokazuje točnu promjenu).

Zona ima TTL 60 s i negativni TTL (SOA minimum) 60 s. Nakon promjene
politike treba provjeriti što vidi sistemski resolver Receivera, preko kojeg
će zapis čitati OpenDMARC, i po potrebi pričekati do 60 s:

```
dig @127.0.0.53 TXT _dmarc.tvrtka.test +short
```

Stanje u laboratoriju: probni prikaz `--policy none` pokrenut je na
Receiveru (`named-checkzone` u redu, zona nepromijenjena); objava (`--apply`)
još nije izvedena.

### OpenDMARC (R2)

Read-only provjere na Receiveru (koraci 0–0d) utvrdile su:

- OpenDMARC 1.4.2 (`1.4.2-4.1build2`), preveden s ugrađenom SPF podrškom;
  koristi libresolv, ne libunbound, pa problem s `.test` iz faze 3 ovdje ne
  postoji.
- systemd jedinica pokreće samo `/usr/sbin/opendmarc` (bez `-p`, `-c`, `-P`),
  bez drop-in datoteka, s `User=opendmarc`, `Type=forking` i
  `PIDFile=/run/opendmarc/opendmarc.pid`, bez sandboxa (`ProtectSystem=no`).
- `/etc/default/opendmarc` jedinica ne koristi (datoteka je „legacy“), pa se
  ne mijenja.
- `/var/lib/opendmarc` nije postojao; systemd ga ne stvara.

`dmarc configure` mijenja samo `/etc/opendmarc.conf`. `Socket` se mijenja u
postojećem retku, a ostale postavke dolaze u blok:

```
Socket                  inet:8893@127.0.0.1

# BEGIN dmarclab dmarc (managed by dmarclab, do not edit by hand)
AuthservID mail.primatelj.test
TrustedAuthservIDs mail.primatelj.test
SPFSelfValidate true
SPFIgnoreResults true
HistoryFile /var/lib/opendmarc/opendmarc.dat
RejectFailures true
HoldQuarantinedMessages true
FailureReports false
# END dmarclab dmarc
```

- `AuthservID` i `TrustedAuthservIDs` su ime Receivera iz `lab.toml`, isto
  ime koje upisuje OpenDKIM, pa OpenDMARC čita samo njegove DKIM rezultate.
- `SPFSelfValidate true` i `SPFIgnoreResults true`: OpenDMARC sam računa SPF
  i ne vjeruje SPF rezultatima iz dolaznih zaglavlja.
- `RejectFailures true` i `HoldQuarantinedMessages true` samo dopuštaju
  OpenDMARC-u da postupi prema politici iz DNS-a (`p=reject` → odbijanje,
  `p=quarantine` → Postfixov hold red, `p=none` → samo zapis). **To je
  očekivanje iz dokumentacije instalirane verzije, ne izmjereni rezultat**;
  potvrđuju ga testovi politika u [scenarios.md](scenarios.md).
- `PidFile`, `PublicSuffixList`, `Syslog`, `UMask`, `UserID`, komentari i
  ručne postavke ostaju netaknuti.

Prije bilo kakvog upisa naredba odbija rad ako:

- jedinica `opendmarc` ima drop-in datoteke, `ExecStart` s `-p`, `-c` ili
  `-P`, ili `PIDFile` različit od `/run/opendmarc/opendmarc.pid`
  (`systemctl show`);
- `/etc/opendmarc.conf` nije obična datoteka korisnika root koju samo root
  smije mijenjati, a korisnik `opendmarc` čitati (servis se odmah pokreće
  kao `opendmarc`);
- `PidFile` u `opendmarc.conf` nije točno jednom postavljen na
  `/run/opendmarc/opendmarc.pid`;
- `/var/lib/opendmarc` ne postoji, nije prava mapa, ne pripada korisniku
  `opendmarc`, vlasnik nema `rwx` ili grupa/ostali smiju pisati; ili
  postojeći `opendmarc.dat` nije obična datoteka korisnika `opendmarc`;
- opcija je aktivna više puta ili su oznake bloka oštećene;
- `opendmarc -n -c` odbije novu konfiguraciju (provjerava se u privremenoj
  datoteci 644 u mapi 755, prije upisa).

dmarclab mapu, vlasnike i dozvole nikad ne mijenja sam: ispisuje naredbu
koju treba izvesti ručno. Mapa se stvara jednom, prije prvog
`dmarc configure`:

```
sudo install -d -o opendmarc -g opendmarc -m 750 /var/lib/opendmarc
sudo python3 -B -m dmarclab dmarc configure            # probni prikaz (sudo: mapa je 750)
sudo python3 -B -m dmarclab dmarc configure --apply
```

`--apply`: zabilježi stanje servisa → sigurnosna kopija `opendmarc.conf` →
upis (vlasnik i dozvole ostaju) → `opendmarc -n -c /etc/opendmarc.conf` →
`systemctl enable` i `restart opendmarc` → čekanje da OpenDMARC sluša na
`127.0.0.1:8893`. Pri grešci se vraća datoteka i prethodno stanje servisa
(prvi put: zaustavljen i onemogućen); poruka iza „Ručno:“ navodi samo ono
što vraćanje nije uspjelo napraviti. Postfix se ovdje ne mijenja: dok se ne
izvede R3, pošta ne prolazi kroz OpenDMARC.

„Nema promjene“ se javlja samo kad je datoteka već ispravna, a servis
aktivan, omogućen i sluša na 8893.

### Postfix: OpenDKIM pa OpenDMARC (R3)

Na Receiveru `postfix milter` sada postavlja:

```
smtpd_milters = inet:127.0.0.1:8891, inet:127.0.0.1:8893
```

OpenDKIM je prvi jer upisuje `dkim=` rezultat koji OpenDMARC čita.
`non_smtpd_milters` i `milter_default_action = tempfail` se ne mijenjaju, a
Sender se ne mijenja (samo OpenDKIM). Prihvaćaju se samo postojeće
vrijednosti koje je postavio dmarclab (prazno, samo 8891, ili oba u tom
redoslijedu); bilo što drugo (tuđi milter, obrnut redoslijed) se odbija.

`postfix milter --apply` na Receiveru odbija rad dok **oba** porta, 8891 i
8893, ne slušaju, jer bi uz `tempfail` Postfix zadržavao svu dolaznu poštu.
Primjena i vraćanje su isti kao u fazi 3 (sigurnosna kopija `main.cf`,
`postfix check`, `postfix reload`, provjera vrijednosti, vraćanje pri
grešci).

`status` na Receiveru ima i redak „OpenDMARC“ (sluša li 127.0.0.1:8893). Dok
je `opendmarc` u `lab.toml` u `services_inactive`, redak je samo INFO; R6 ga
premješta u `services_active` tek nakon laboratorijske provjere.

### Zaštita od lažnih Authentication-Results zaglavlja (R3b)

Napadač može u poruku upisati vlastito zaglavlje
`Authentication-Results: mail.primatelj.test; dkim=pass ...`. Ako ga
OpenDMARC pročita kao rezultat našeg OpenDKIM-a, lažna poruka mogla bi
dobiti `dmarc=pass`. OpenDKIM na Receiveru podržava `RemoveARFrom` i
`RemoveARAll`, ali dokumentacija instalirane verzije nije jednoznačna, pa se
zaštita uvodi tek nakon mjerenja:

1. S7 **bez zaštite** (osnovno mjerenje), uz `p=none`.
2. `sudo python3 -B -m dmarclab dkim configure --remove-ar` (probni prikaz),
   zatim s `--apply`. U blok `dmarclab dkim` dodaju se
   `RemoveARFrom mail.primatelj.test` i `RemoveARAll yes`, kroz isti siguran
   postupak kao u fazi 3 (sigurnosna kopija, `opendkim -n`,
   `opendkim-testkey`, vraćanje pri grešci).
3. S7 **ponovno**.

Zaštita se smije proglasiti uspješnom samo ako u isporučenoj poruci nema
podmetnutog zaglavlja, a OpenDMARC daje `dmarc=fail`. Jednom uključena
zaštita ostaje i pri kasnijem `dkim configure` bez opcije; isključuje se
samo ručno (vraćanjem sigurnosne kopije). Opcija je dopuštena samo na
Receiveru.

### Izvještaji (R5)

Tri naredbe, samo na Receiveru i uz sudo. Bez `--apply` samo provjeravaju;
s `--apply` traže potvrdu. Postupak, sigurnosne provjere i popis onoga što
NIJE PROVJERENO opisani su u [reporting.md](reporting.md).

| Naredba | Što radi |
|---|---|
| `dmarc db-setup` | stvara `/root/.opendmarc-db` (root:root 600), učitava shemu paketa, stvara korisnika `opendmarc` s pravima samo na bazu `opendmarc` i provjerava prijavu; odbija postojeću bazu ili korisnika; ograničeno vraćanje |
| `dmarc import <arhiva> --series <naziv>` | kopira arhivirani HistoryFile (izvornik se samo čita), uvozi kopiju s `opendmarc-import` i provjerava broj poruka; tri zaštite od dvostrukog uvoza |
| `dmarc report --series <naziv> --interval <s>` | `opendmarc-reports --test` u novoj mapi, provjera da se baza nije promijenila, provjera da XML sadrži samo laboratorijske domene i IP adrese, kopija samo uz `--copy-to` |

Odluke:
- `opendmarc-importstats` se nikad ne poziva, jer nakon uspješnog uvoza
  briše arhivu.
- Lozinka ide samo kroz stdin, privremenu datoteku s opcijama klijenta (600)
  ili varijablu `OPENDMARC_PASSWORD` procesa; nikad kroz argumente ni u
  ispis.
- Rotacija živog HistoryFilea nije dio CLI-ja dok se ponašanje OpenDMARC-a
  nakon rotacije ne izmjeri.
- Slanje izvještaja e-poštom nije dio CLI-ja.

Postojeća arhiva `opendmarc.dat.OLD.6073` uvozi se kao zasebna serija
`none-r-0`.

### Redoslijed u laboratoriju (Receiver, iz `/mnt/dmarc`)

```
python3 -B -m dmarclab dmarc publish --policy none
sudo python3 -B -m dmarclab dmarc publish --policy none --apply
dig @127.0.0.53 TXT _dmarc.tvrtka.test +short

sudo install -d -o opendmarc -g opendmarc -m 750 /var/lib/opendmarc
sudo python3 -B -m dmarclab dmarc configure
sudo python3 -B -m dmarclab dmarc configure --apply
ss -ltn | grep -E ':(8891|8893) '
sudo journalctl -u opendmarc -n 30 --no-pager

python3 -B -m dmarclab postfix milter
sudo python3 -B -m dmarclab postfix milter --apply
postconf -h smtpd_milters
python3 -B -m dmarclab status
```

Zatim scenariji i politike prema [scenarios.md](scenarios.md), a izvještaji
prema [reporting.md](reporting.md).

### Provjera faze 4 u laboratoriju

Stanje 10. 12. 2026. (dokazi u `results/`, vidi
[scenarios.md](scenarios.md) i [reporting.md](reporting.md)):
- **Korak 1:** potvrđen (`r1-publish.txt`).
- **Korak 2:** potvrđeni su aktivan i omogućen servis i port 8893
  (`r2-configure.txt`). OpenDMARC je pisao HistoryFile, a arhiva ima
  7 zapisa. Ponovni `dmarc configure` i `journalctl` nisu zabilježeni.
- **Korak 3:** potvrđen (`r3-postfix.txt`).
- **Korak 4:** potvrđen (S1: `dkim=pass`, `spf=pass`, `dmarc=pass`).
- **Koraci 5 i 6:** još nisu izvedeni.

1. `dmarc publish --apply`: `dig` vraća zapis s `p=none`.
2. `dmarc configure --apply`: `opendmarc` aktivan i omogućen, 8893 sluša,
   `journalctl -u opendmarc` bez grešaka; ponovni `dmarc configure` javlja
   „Nema promjene“; `stat /var/lib/opendmarc` i nakon prve poruke
   `stat /var/lib/opendmarc/opendmarc.dat` (vlasnik `opendmarc`).
3. `postfix milter --apply`: `smtpd_milters` u redoslijedu 8891, 8893.
4. S1 isporučena s `dkim=pass` i `dmarc=pass` (`mail fetch --user korisnik`).
5. Testovi politika i S7 prema [scenarios.md](scenarios.md).
6. Tek tada R6: `opendmarc` iz `services_inactive` u `services_active` za
   Receiver u `lab.toml`.

### Testovi (Windows)

`python -m pytest`: 443 prolaza, 2 preskočena (POSIX test dozvola i test
simboličke poveznice, koje Windows bez prava ne dopušta).
Nove datoteke testova: `tests/test_dmarc.py`, `tests/test_mail.py`,
`tests/test_attack_scenarios.py`, `tests/test_reports.py`; proširene:
`test_cli.py`, `test_dkim.py`, `test_dns_records.py`, `test_postfix.py`,
`test_system.py`.
