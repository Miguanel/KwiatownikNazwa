"""Surowe cytaty (data/do_tlumaczenia.json, zapisuje Siedziba): informacje w oryginalnym jezyku, ktore czekaja na tlumaczenie.
Stoja w tym rozdziale, w ktorym bedzie ich tlumaczenie. Tresci leczniczych plik nie zawiera, tylko ich liczbe (wstrzymane)."""
import json
import os

from flask import current_app

ROZDZIALY = {'opis': 'rozpoznawanie', 'wystepowanie': 'natura', 'uprawa': 'cykl', 'czesci_rosliny': 'surowce', 'sklad': 'surowce',
             'barwienie': 'zastosowanie', 'kosmetyka': 'zastosowanie', 'bezpieczenstwo': 'bezpieczenstwo'}      # reszta: tajemna
JEZYKI = {'de': 'niemiecki', 'en': 'angielski', 'ja': 'japoński', 'zh': 'chiński', 'ru': 'rosyjski', 'uk': 'ukraiński', 'fr': 'francuski',
          'cs': 'czeski', 'sk': 'słowacki', 'es': 'hiszpański', 'pt': 'portugalski', 'it': 'włoski', 'nl': 'niderlandzki', 'hu': 'węgierski',
          'lt': 'litewski', 'et': 'estoński', 'bg': 'bułgarski', 'ko': 'koreański', 'sv': 'szwedzki', 'ro': 'rumuński', 'la': 'łacina',
          'tr': 'turecki', 'ar': 'arabski', 'hi': 'hindi', 'fi': 'fiński', 'da': 'duński', 'no': 'norweski', 'el': 'grecki', 'lv': 'łotewski',
          'hr': 'chorwacki', 'sr': 'serbski', 'sl': 'słoweński', 'be': 'białoruski', 'vi': 'wietnamski', 'fa': 'perski', 'he': 'hebrajski'}
_cache = {'key': None, 'rosliny': {}}


def _rosliny():
    path = os.path.join(current_app.root_path, '..', 'data', 'do_tlumaczenia.json')
    try:
        key = (path, os.path.getmtime(path))
        if _cache['key'] != key:
            with open(path, encoding='utf-8') as f:
                _cache.update(key=key, rosliny=json.load(f).get('rosliny') or {})
        return _cache['rosliny']
    except (OSError, ValueError, AttributeError):
        return {}


def surowe_rosliny(plant_id):
    """{'rozdzialy': {rozdzial: [{id, odcisk, tekst, jezyk, jezyk_nazwa, zrodlo, url}]}, 'wstrzymane': liczba}."""
    r = _rosliny().get(plant_id) or {}
    out = {}
    for x in r.get('wpisy') or []:
        if str(x.get('url') or '').startswith(('http://', 'https://')):
            out.setdefault(ROZDZIALY.get(x.get('dzial'), 'tajemna'), []).append(
                {**x, 'jezyk_nazwa': JEZYKI.get(x['jezyk'], x['jezyk'])})
    return {'rozdzialy': out, 'wstrzymane': int(r.get('wstrzymane') or 0)}
