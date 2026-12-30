# app/utils/mg.py
"""Ukryta podstrona /mg/ - narzedzia niezwiazane z Kwiatownikiem, do pobrania.

Opisy i sumy SHA-256 sa w data/mg.json, pliki w static/mg/, zrzuty ekranu w static/mg/zrzuty/. Obie rzeczy zapisuje mg_dodaj.py.
Przy budowie strony (freeze.py) suma kazdego pliku jest liczona od nowa i porownywana z zapisana.
Gdy sie nie zgadza albo pliku brak, przycisk "Pobierz" znika, ale reszta strony buduje sie normalnie."""
import hashlib
import json
import os
import re

NAZWA_PLIKU = re.compile(r'^[a-z0-9][a-z0-9._-]*$')
SUMA = re.compile(r'^[0-9a-f]{64}$')


def sha256_pliku(sciezka):
    h = hashlib.sha256()
    with open(sciezka, 'rb') as f:
        for kawalek in iter(lambda: f.read(1024 * 1024), b''):
            h.update(kawalek)
    return h.hexdigest()


def rozmiar_tekst(bajty):
    if bajty < 1024 * 1024:
        return f'{max(1, round(bajty / 1024))} KB'
    return f'{bajty / 1024 / 1024:.1f} MB'.replace('.', ',')


def _stan(narzedzie, folder):
    """'ok' | 'brak' | 'zmieniony'"""
    plik, suma = str(narzedzie.get('plik') or ''), str(narzedzie.get('sha256') or '')
    if not NAZWA_PLIKU.match(plik) or not SUMA.match(suma):
        return 'brak'
    sciezka = os.path.join(folder, plik)
    if not os.path.isfile(sciezka):
        return 'brak'
    return 'ok' if sha256_pliku(sciezka) == suma else 'zmieniony'


def wczytaj_narzedzia(plik_danych, folder):
    """Sekcje z narzedziami i stanem kazdego pliku. Brak albo uszkodzony plik danych = pusta lista."""
    try:
        with open(plik_danych, encoding='utf-8') as f:
            sekcje = json.load(f).get('sekcje', [])
    except (OSError, ValueError, AttributeError):
        return []
    wynik = []
    for s in sekcje:
        lista = []
        for n in s.get('narzedzia', []):
            n = dict(n, stan=_stan(n, folder))
            if n['stan'] == 'ok':
                n['rozmiar'] = rozmiar_tekst(os.path.getsize(os.path.join(folder, n['plik'])))
                n['bloki'] = [n['sha256'][i:i + 8] for i in range(0, 64, 8)]
            zrzut = str(n.get('zrzut') or '')
            n['zrzut'] = zrzut if NAZWA_PLIKU.match(zrzut) and os.path.isfile(os.path.join(folder, 'zrzuty', zrzut)) else ''
            n['adres'] = n['adres'] if str(n.get('adres') or '').startswith('https://') else ''
            lista.append(n)
        if lista:
            wynik.append({'nazwa': s.get('nazwa', ''), 'id': f'sekcja-{len(wynik) + 1}', 'narzedzia': lista})
    return wynik
