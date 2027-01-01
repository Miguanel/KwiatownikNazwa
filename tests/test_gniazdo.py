"""Podstrona /gniazdo/landingpage/: python -m pytest tests/test_gniazdo.py"""
import json
import os
import re
import sys

import pytest

BAZA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BAZA)


@pytest.fixture(scope='module')
def klient():
    from app import create_app
    return create_app().test_client()


def _json(*s):
    with open(os.path.join(BAZA, *s), encoding='utf-8') as f:
        return json.load(f)


def test_strona_i_wszystkie_jej_pliki(klient):
    html = klient.get('/gniazdo/landingpage/').get_data(as_text=True)
    css = klient.get('/static/gniazdo/gniazdo.css').get_data(as_text=True)
    pliki = set(re.findall(r'/static/gniazdo/([\w./-]+)', html)) | set(re.findall(r'url\(([\w-]+\.\w+)\)', css))
    assert len(pliki) > 20
    assert [p for p in pliki if klient.get('/static/gniazdo/' + p).status_code != 200] == []


def test_cytaty_sa_doslownie_z_kart_roslin(klient):
    for c in _json('data', 'gniazdo_cytaty.json'):
        fakty = _json('data', 'plants', c['id'] + '.json')['wiedza']['fakty']
        assert any(f.get('cytat') == c['cytat'] and f['zrodlo']['url'] == c['url'] for f in fakty), c['id']


def test_skrypt_uzywa_istniejacych_obrazkow():
    atlas = _json('static', 'gniazdo', 'atlas.json')
    with open(os.path.join(BAZA, 'static', 'gniazdo', 'gniazdo.js'), encoding='utf-8') as f:
        nazwy = set(re.findall(r"rys\('(\w+[a-z0-9])'", f.read()))
    assert nazwy and nazwy <= set(atlas)


def test_menu_i_mapa_strony(klient):
    assert '/gniazdo/landingpage/' in klient.get('/nie-lacz/').get_data(as_text=True)
    assert '/gniazdo/landingpage/' in klient.get('/sitemap.xml').get_data(as_text=True)


def test_linki_do_roslin_istnieja(klient):
    """freeze.py wchodzi pod każdy adres z url_for - nieistniejąca roślina przerywa budowę całej strony."""
    html = klient.get('/gniazdo/landingpage/').get_data(as_text=True)
    adresy = set(re.findall(r'/plant/\w+/', html))
    assert adresy and all(klient.get(a).status_code == 200 for a in adresy)


def test_diagram_jest_spojny():
    d = _json('data', 'gniazdo_diagram.json')
    znane = {k['id'] for k in d['kroki']}
    assert len(znane) == len(d['kroki']) <= 60
    assert all(x['z'] in znane and x['do'] in znane for x in d['linie'])
    assert all(len(k['tekst']) <= 80 and len(k['opis']) <= 500 and k['typ'] in ('krok', 'pytanie')
               and k['gdzie'] in ('komputer', 'siedziba', 'strona') for k in d['kroki'])


def test_formularze_maja_zgode_i_pulapke(klient):
    html = klient.get('/gniazdo/landingpage/').get_data(as_text=True)
    assert 'name="zgoda" required' in html and html.count('class="pulapka"') == 3
