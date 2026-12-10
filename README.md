DMARC IMPLEMENTACIJA – OSNOVNO VIRTUALNO OKRUŽENJE (v1)
Datum konfiguracije: 4.12.2026.
Član 1 (Josip) – virtualno okruženje i mail poslužitelji

1. VIRTUALNI STROJEVI
Sustav: Ubuntu Server 24.04.5 LTS (x86-64)
VirtualBox mreža: Internal Network, naziv DMARC-LAB
Mreža: 192.168.50.0/24; bez zadanog gatewaya
DNS: 192.168.50.20

DMARC-Sender   192.168.50.10  mail.tvrtka.test
DMARC-Receiver 192.168.50.20  mail.primatelj.test
DMARC-Tester   192.168.50.30  tester.primatelj.test

2. UVOZ I POKRETANJE
U VirtualBoxu odabrati Import Appliance i učitati DMARC_v1.ova.
Prije pokretanja provjeriti na sva tri stroja Adapter 1:
Internal Network, DMARC-LAB, Virtual Cable Connected.
Ostali adapteri trebaju biti isključeni. MAC adrese moraju biti
međusobno različite. Ne koristiti Bridged Adapter ni NAT za testiranje.
Pokrenuti Receiver, zatim Sender i Tester.
Prijava na sva tri virtualna stroja (Sender, Receiver i Tester):
  Korisničko ime: vboxuser
  Lozinka: user
Ista lozinka koristi se i za sudo naredbe.
Ne pokretati dvije kopije istog laboratorija na istoj internoj mreži.

3. SERVISI I KORISNICI
Sender: Postfix, Dovecot; OpenDKIM instaliran, zaustavljen.
Receiver: Postfix, Dovecot, BIND9, MariaDB; OpenDKIM i OpenDMARC
instalirani, zaustavljeni.
Tester: Python 3.12.3, pip, Swaks, DNS i mrežni alati.

Sender: zaposlenik@tvrtka.test, direktor@tvrtka.test, reports@tvrtka.test
Receiver: korisnik@primatelj.test

Pristup računima elektroničke pošte (IMAP/IMAPS):
  Virtualni stroj    Korisničko ime    Lozinka
  DMARC-Sender       zaposlenik        user
  DMARC-Sender       direktor          user
  DMARC-Sender       reports           user
  DMARC-Receiver     korisnik          user

Sve navedene lozinke namijenjene su isključivo izoliranom laboratoriju.
Zbog slabe zajedničke lozinke ne koristiti ove račune izvan laboratorija.

4. KONFIGURACIJE
Svi strojevi: /etc/netplan/99-dmarc.yaml
Sender i Receiver: /etc/postfix/main.cf
Sender i Receiver: /etc/dovecot/conf.d/99-dmarc-lab.conf
Receiver:
  /etc/bind/named.conf.options
  /etc/bind/named.conf.local
  /etc/bind/db.tvrtka.test
  /etc/bind/db.primatelj.test
  /etc/bind/db.192.168.50
Pohrana poruka: ~/Maildir (za svakog mail korisnika)
Kopije konfiguracija i rezultati: /home/vboxuser/DMARC_projekt/
na svakom stroju zasebno (Sender 5, Receiver 10, Tester 5 datoteka).

5. PROVJERE NAKON UVOZA
Na svakom stroju: hostname; ip -br addr; ip route
Na Receiveru:
  systemctl is-active postfix dovecot named mariadb
  sudo named-checkconf -z
Na Testeru:
  ping -c 4 192.168.50.10
  ping -c 4 192.168.50.20
  dig @192.168.50.20 tvrtka.test MX +short
  dig @192.168.50.20 primatelj.test MX +short
  dig @192.168.50.20 -x 192.168.50.10 +short
  nc -vz mail.tvrtka.test 25
  nc -vz mail.primatelj.test 25
  curl -k -u zaposlenik -X 'STATUS INBOX (MESSAGES)' imaps://mail.tvrtka.test/
  curl -k -u korisnik -X 'STATUS INBOX (MESSAGES)' imaps://mail.primatelj.test/

6. REZULTATI PRIJE IZVOZA
Svih šest ping testova: 0% gubitka paketa.
DNS A, MX i PTR zapisi provjereni.
Dvosmjerna SMTP isporuka uspješna; logovi sadrže status=sent.
Postfix je isporučio poruke u Maildir, Dovecot ih može pročitati.
SMTP 25, IMAP 143, IMAPS 993 dostupni na oba poslužitelja.
Obje IMAPS prijave uspješne, svaki sandučić sadržavao je jednu poruku.
Opcija -k korištena je samo u laboratoriju: pouzdanost TLS
certifikata nije provjerena.

7. NASTAVAK PROJEKTA
Član 2: konfigurirati SPF, DKIM i DMARC te politike none,
quarantine i reject. Sigurnosni servisi nisu još aktivirani.
Član 3: pripremiti i provesti kontrolirane laboratorijske testove.
Član 4: konfigurirati izvještavanje, analizirati rezultate i
objediniti dokumentaciju. MariaDB je instalirana; konfiguracija
DMARC izvještavanja nije dovršena niti provjerena.
Sve aktivnosti isključivo unutar izolirane mreže s testnim domenama.
OVA i ovaj README (sadrži lozinke) dijeliti samo privatno s članovima tima.
Prije promjena preporučuje se snapshot vlastite kopije.

Napomena: provjere su provedene na izvornim virtualnim strojevima.
Nakon izvoza potrebno je provjeriti uvezenu kopiju na drugom računalu.

8. STANJE PROJEKTA I UPUTE ZA ČLANOVE TIMA (dopuna, 10.12.2026.)
Član 2: SPF, DKIM i DMARC (p=none) implementirani su i provjereni u
laboratoriju. OpenDKIM radi na Senderu i Receiveru, a OpenDMARC na
Receiveru. Scenariji S1–S7 izvedeni su uz p=none. MariaDB baza za
izvještaje je postavljena, a prvi XML izvještaj izrađen je i učitan u
dmarcian.
Još nije testirano: politike p=quarantine i p=reject, ponavljanje
napada nakon promjene politike, S8 i usporedba prije i poslije
optimizacije.
Upute za pokretanje, provjere i sigurno korištenje alata:
  docs/pokretanje.md   – ulazna točka za sve članove
  docs/scenarios.md    – scenariji napada i testovi politika (Član 3)
  docs/reporting.md    – baza, uvoz, XML izvještaji, dmarcian (Član 4)
  docs/implementation.md – tehnički opis implementacije (Član 2)
Ne pokretati opendmarc-importstats: ta skripta nakon uspješnog uvoza
briše HistoryFile. Za uvoz koristiti dmarc import (docs/reporting.md).
