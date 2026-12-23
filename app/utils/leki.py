"""Ziola i leki (data/ziola_i_leki.json, zapisuje Siedziba): "Nie lacz z" i "Od rosliny do leku".
Ostrzezenia sa doslownymi zdaniami ze zrodla albo z dawnego wpisu Kwiatownika (wtedy bez zrodla i tak podpisane).
Pary roslina-lek sa tu dopiero po zgodzie fachowca."""
import json
import os

from flask import current_app

_cache = {'mtime': None, 'data': {}}


def dane():
    path = os.path.join(current_app.root_path, '..', 'data', 'ziola_i_leki.json')
    try:
        mtime = os.path.getmtime(path)
        if _cache['mtime'] != mtime:
            with open(path, encoding='utf-8') as f:
                d = json.load(f)
            _cache.update(mtime=mtime, data=d if isinstance(d, dict) else {})
    except (OSError, ValueError):
        return {}
    return _cache['data']


def leki_rosliny(plant_id):
    """{'nie_lacz': [{tekst, nazwy, zrodlo, url}], 'leki': [...]} - jedno zdanie raz, z lista grup lekow."""
    w = (dane().get('rosliny') or {}).get(plant_id) or {}
    zdania = {}
    for x in w.get('nie_lacz') or []:
        z = zdania.setdefault(x['tekst'], {**x, 'nazwy': []})
        z['nazwy'].append(x['nazwa'])
    return {'nie_lacz': list(zdania.values()), 'leki': w.get('leki') or []}


def wg_lekow():
    """[{klucz, nazwa, rosliny: [{id, nazwa, zdania: [{tekst, url, zrodlo}]}]}] do strony /nie-lacz/."""
    d = dane()
    out = []
    for k, nazwa in (d.get('grupy') or {}).items():
        rosliny = []
        for pid, w in (d.get('rosliny') or {}).items():
            zd = [x for x in w.get('nie_lacz') or [] if x['grupa'] == k]
            if zd:
                rosliny.append({'id': pid, 'nazwa': w['nazwa'], 'zdania': zd})
        if rosliny:
            out.append({'klucz': k, 'nazwa': nazwa, 'rosliny': sorted(rosliny, key=lambda r: r['nazwa'].lower())})
    return out
