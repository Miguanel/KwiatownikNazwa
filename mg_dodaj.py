# mg_dodaj.py
"""Dodaje albo podmienia narzedzie na podstronie /mg/.

Podmiana pliku na nowa wersje:
    python mg_dodaj.py mieszoliteror "X:\\mieszacz-liter\\strona\\mieszoliteror.apk" --wersja 1.2
Nowe narzedzie:
    python mg_dodaj.py moje-id "X:\\folder\\program.exe" --wersja 1.0 --nazwa "Moj program" --opis "Co robi." --sekcja "Programy na Windows" --wymagania "Windows 10 lub 11"
Zrzut ekranu, opis albo inna sekcja (bez zmiany pliku):
    python mg_dodaj.py moje-id --zrzut "X:\\folder\\zrzut.png" --sekcja "Gry"
Link do wersji w przegladarce:
    python mg_dodaj.py moje-id --adres https://przyklad.pl/gra/
Usuniecie:
    python mg_dodaj.py moje-id --usun

Kopiuje plik do static/mg/, liczy SHA-256 i zapisuje ja w data/mg.json. Niczego nie wysyla na GitHub.
Plik .exe jest pakowany do .zip (.gitignore pomija pliki .exe)."""
import argparse
import datetime
import json
import os
import re
import shutil
import sys
import zipfile

BAZA = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BAZA, 'app', 'utils'))  # sam plik mg.py - skrypt dziala bez zainstalowanego Flaska
from mg import NAZWA_PLIKU, rozmiar_tekst, sha256_pliku  # noqa: E402

LIMIT = 95 * 1024 * 1024  # GitHub odrzuca pliki powyzej 100 MB


def main(argv=None, baza=BAZA):
    p = argparse.ArgumentParser(description='Narzedzia na /mg/')
    p.add_argument('id')
    p.add_argument('plik', nargs='?')
    for pole in ('wersja', 'nazwa', 'opis', 'sekcja', 'system', 'wymagania', 'uwaga', 'adres', 'zrzut'):
        p.add_argument('--' + pole)
    p.add_argument('--usun', action='store_true')
    a = p.parse_args(argv)

    if a.zrzut and not (os.path.isfile(a.zrzut) and os.path.splitext(a.zrzut)[1].lower() in ('.png', '.jpg', '.jpeg', '.webp')):
        sys.exit('Zrzut musi byc istniejacym plikiem png, jpg albo webp.')
    if a.adres and not a.adres.startswith('https://'):
        sys.exit('Adres musi zaczynac sie od https://')
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', a.id):
        sys.exit('Id moze miec tylko male litery bez polskich znakow, cyfry i myslnik.')
    dane, folder = os.path.join(baza, 'data', 'mg.json'), os.path.join(baza, 'static', 'mg')
    os.makedirs(folder, exist_ok=True)
    spis = {'sekcje': []}
    if os.path.isfile(dane):
        with open(dane, encoding='utf-8') as f:
            spis = json.load(f)
    sekcja, wpis = next(((s, n) for s in spis['sekcje'] for n in s['narzedzia'] if n['id'] == a.id), (None, None))
    stary = wpis.get('plik') if wpis else None
    stary_zrzut = wpis.get('zrzut') if wpis else None
    nowy_zrzut = stary_zrzut

    if a.usun:
        if not wpis:
            sys.exit(f'Nie ma narzedzia "{a.id}".')
        sekcja['narzedzia'].remove(wpis)
        nowy = nowy_zrzut = None
    elif wpis and not a.plik:
        if a.wersja:
            sys.exit('Nowa wersja wymaga podania pliku.')
        nowy = stary
    else:
        if not a.plik or not os.path.isfile(a.plik):
            sys.exit('Podaj sciezke do istniejacego pliku.')
        if not a.wersja:
            sys.exit('Podaj --wersja, np. --wersja 1.2')
        if not wpis and not (a.nazwa and a.opis and a.sekcja):
            sys.exit('Nowe narzedzie wymaga --nazwa, --opis i --sekcja.')
        rozsz = os.path.splitext(a.plik)[1].lower()
        if a.plik.lower().endswith('.user.js'):
            rozsz = '.user.js'  # po tej koncowce Tampermonkey rozpoznaje skrypt
        pakuj = rozsz == '.exe'
        # wersja w nazwie: przegladarki trzymaja pliki ze /static/ przez 7 dni, wiec nowa wersja musi miec nowy adres
        nowy = f'{a.id}-{a.wersja.lower()}{".zip" if pakuj else rozsz}'
        if not NAZWA_PLIKU.match(nowy):
            sys.exit(f'Zla nazwa pliku: {nowy}')
        cel, tmp = os.path.join(folder, nowy), os.path.join(folder, nowy + '.tmp')
        if pakuj:
            with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as z:
                z.write(a.plik, os.path.basename(a.plik))
        else:
            shutil.copyfile(a.plik, tmp)
        if os.path.getsize(tmp) > LIMIT:
            os.remove(tmp)
            sys.exit('Plik ma ponad 95 MB - GitHub go nie przyjmie.')
        if nowy == stary and sha256_pliku(tmp) != wpis.get('sha256'):
            os.remove(tmp)
            sys.exit(f'Wersja {a.wersja} juz jest, a plik jest inny. Podaj nowy numer w --wersja.')
        os.replace(tmp, cel)
        wpis = wpis or {'id': a.id}
        wpis.update(wersja=a.wersja, data=datetime.date.today().isoformat(), plik=nowy, sha256=sha256_pliku(cel))

    if not a.usun:
        if a.zrzut:
            # skrot tresci w nazwie: nowy zrzut ma nowy adres, wiec przegladarka nie pokaze starego
            nowy_zrzut = f'{a.id}-{sha256_pliku(a.zrzut)[:8]}{os.path.splitext(a.zrzut)[1].lower()}'
            os.makedirs(os.path.join(folder, 'zrzuty'), exist_ok=True)
            shutil.copyfile(a.zrzut, os.path.join(folder, 'zrzuty', nowy_zrzut))
            wpis['zrzut'] = nowy_zrzut
        if a.sekcja and (not sekcja or sekcja['nazwa'] != a.sekcja):
            if sekcja:
                sekcja['narzedzia'].remove(wpis)
            sekcja = next((s for s in spis['sekcje'] if s['nazwa'] == a.sekcja), None)
            if not sekcja:
                sekcja = {'nazwa': a.sekcja, 'narzedzia': []}
                spis['sekcje'].append(sekcja)
            sekcja['narzedzia'].append(wpis)
        for pole in ('nazwa', 'opis', 'system', 'wymagania', 'uwaga', 'adres'):
            if getattr(a, pole):
                wpis[pole] = getattr(a, pole)

    spis['sekcje'] = [s for s in spis['sekcje'] if s['narzedzia']]
    with open(dane + '.tmp', 'w', encoding='utf-8', newline='\n') as f:
        json.dump(spis, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(dane + '.tmp', dane)
    if stary and stary != nowy and os.path.isfile(os.path.join(folder, stary)):
        os.remove(os.path.join(folder, stary))
    if stary_zrzut and stary_zrzut != nowy_zrzut and os.path.isfile(os.path.join(folder, 'zrzuty', stary_zrzut)):
        os.remove(os.path.join(folder, 'zrzuty', stary_zrzut))
    if nowy:
        print(f'{wpis["nazwa"]} {wpis["wersja"]}: static/mg/{nowy} ({rozmiar_tekst(os.path.getsize(os.path.join(folder, nowy)))})\nSHA-256: {wpis["sha256"]}')
    else:
        print(f'Usunieto {a.id}.')


if __name__ == '__main__':
    main()
