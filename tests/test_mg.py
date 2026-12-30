"""Podstrona /mg/: python -m pytest tests/test_mg.py"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mg_dodaj
from app.utils.mg import sha256_pliku, wczytaj_narzedzia


@pytest.fixture
def baza(tmp_path):
    (tmp_path / 'data').mkdir()
    (tmp_path / 'p.exe').write_bytes(b'program')
    (tmp_path / 'q.apk').write_bytes(b'apk\r\n1')
    return tmp_path


NOWE = ['--nazwa', 'P', '--opis', 'O', '--sekcja', 'S']


def dodaj(baza, *a):
    mg_dodaj.main(list(a), baza=str(baza))
    return wczytaj(baza)


def wczytaj(baza):
    return wczytaj_narzedzia(str(baza / 'data/mg.json'), str(baza / 'static/mg'))


def test_dodanie_podmiana_i_usuniecie(baza):
    n = dodaj(baza, 'q', str(baza / 'q.apk'), '--wersja', '1.0', *NOWE)[0]['narzedzia'][0]
    assert n['stan'] == 'ok' and n['sha256'] == sha256_pliku(baza / 'q.apk') and ''.join(n['bloki']) == n['sha256']
    (baza / 'q.apk').write_bytes(b'inny')
    with pytest.raises(SystemExit):                          # inny plik pod tym samym numerem wersji
        dodaj(baza, 'q', str(baza / 'q.apk'), '--wersja', '1.0')
    assert wczytaj(baza)[0]['narzedzia'][0]['stan'] == 'ok'
    dodaj(baza, 'q', str(baza / 'q.apk'), '--wersja', '1.1')
    assert os.listdir(baza / 'static/mg') == ['q-1.1.apk']
    assert dodaj(baza, 'q', '--usun') == [] and os.listdir(baza / 'static/mg') == []


def test_zrzut_sekcja_i_adres_bez_pliku(baza):
    dodaj(baza, 'q', str(baza / 'q.apk'), '--wersja', '1.0', *NOWE)
    (baza / 'a.png').write_bytes(b'1')
    n = dodaj(baza, 'q', '--zrzut', str(baza / 'a.png'), '--sekcja', 'Gry', '--adres', 'https://x.pl/')
    assert [s['nazwa'] for s in n] == ['Gry'] and n[0]['narzedzia'][0]['zrzut'] and n[0]['narzedzia'][0]['stan'] == 'ok'
    (baza / 'a.png').write_bytes(b'2')
    dodaj(baza, 'q', '--zrzut', str(baza / 'a.png'))
    assert len(os.listdir(baza / 'static/mg/zrzuty')) == 1        # stary zrzut znika
    with pytest.raises(SystemExit):
        dodaj(baza, 'q', '--adres', 'javascript:alert(1)')
    dodaj(baza, 'q', '--usun')
    assert os.listdir(baza / 'static/mg/zrzuty') == []


def test_exe_trafia_do_zip(baza):
    assert dodaj(baza, 'p', str(baza / 'p.exe'), '--wersja', '1', *NOWE)[0]['narzedzia'][0]['plik'] == 'p-1.zip'


def test_zmieniony_lub_brakujacy_plik_wylacza_pobieranie(baza):
    dodaj(baza, 'q', str(baza / 'q.apk'), '--wersja', '1.0', *NOWE)
    plik = baza / 'static/mg/q-1.0.apk'
    plik.write_bytes(b'podmieniony')
    assert wczytaj(baza)[0]['narzedzia'][0]['stan'] == 'zmieniony'
    plik.unlink()
    assert wczytaj(baza)[0]['narzedzia'][0]['stan'] == 'brak'


def test_sciezka_poza_folderem_i_brak_danych(baza):
    assert wczytaj(baza) == []
    (baza / 'data/mg.json').write_text(json.dumps({'sekcje': [{'nazwa': 'S', 'narzedzia': [{'id': 'x', 'plik': '../../q.apk', 'sha256': 'a' * 64}]}]}))
    assert wczytaj(baza)[0]['narzedzia'][0]['stan'] == 'brak'


def test_strona_jest_ukryta():
    from app import create_app
    k = create_app().test_client()
    html = k.get('/mg/').get_data(as_text=True)
    assert 'noindex' in html
    for adres in ('/sitemap.xml', '/robots.txt', '/nie-lacz/'):
        assert '/mg' not in k.get(adres).get_data(as_text=True)
