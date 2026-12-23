"""Przepisy lecznicze napisane przez AI bez zrodla: zakladka "Nieprzetestowane" w Przepisniku.

Model AI napisal je na poczatku projektu i nikt ich nie sprawdzil. Dlatego:
  - nie ma ich w zwyklych listach, wyszukiwarkach ani na stronach roslin (app.utils.helpers.get_all_recipes),
  - widac je tylko w zakladce "Nieprzetestowane", bez dawkowania, z miejscem na potwierdzenie i komentarz,
  - przepisy z trujaca roslina w skladzie oraz na stany, w ktorych trzeba wezwac pomoc, nie sa pokazywane wcale.
Do zwyklych list przepis wraca, gdy jego odcisk jest w data/przetestowane.json. Ten plik zapisuje Siedziba
(/przetestowane) po decyzji fachowca. Potwierdzenia czytelnikow sa dla niego wskazowka i same niczego nie zmieniaja.
Odcisk liczy sie z tresci, wiec zmiana przepisu uniewaznia decyzje. Ten sam kod ma
KwiatownikSiedziba/app/knowledge/przetestowane.py - zmieniaj oba naraz.
"""
import hashlib
import json
import os
import re

TRUJACE = re.compile(r"glistnik|jaskółcze ziele|lule?k\w* czarn|lulkow|tojad|naparstnic|pokrzyk|belladon|konwali|\bcis\w{0,3}\b|bielu[nń]|"
                     r"szale[jń]|szczw[oó][łl]|zimowit|ciemierni|ciemierzyc|ostróżk|wilcz\w+ (?:jagod|łyk)|wawrzynek|oleand|"
                     r"kopytnik|barszcz\w* sosn|muchomor|rtęć|arszenik", re.I)
NAGLE = re.compile(r"gangren|martwicz|martwic[aęy]|ukąsz|\bjady\b|jad\w* (?:węż|żmi)|żmij|seps[aęy]|posocznic|zawał|udar\w* mózg|"
                   r"zakażeni\w* złośliw|nowotw|zatruci\w* (?:grzyb|krwi)|krwotok|niemowl|poroni|chirurgi|złaman\w* otwart", re.I)
_cache = {}


def _adres(z):
    return (isinstance(z, dict) and z.get('url')) or (isinstance(z, str) and 'http' in z)


def od_ai(r):
    """Przepis leczniczy napisany przez AI, bez adresu zrodla."""
    if not r.get('wygenerowano_ai') or 'medyczn' not in str(r.get('typ') or ''):
        return False
    z = r.get('zrodla') or []
    return not any(_adres(x) for x in (z if isinstance(z, list) else [z]) + [r.get('zrodlo')])


def odcisk(r):
    d = {k: v for k, v in r.items() if not k.startswith('_') and k != 'slug'}
    return hashlib.sha256(json.dumps(d, ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest()[:24]


def grozny(r):
    """Trujaca roslina w skladzie (nazwa przed uwagami "nie pomyl z...") albo stan nagly w tytule lub zastosowaniu."""
    nazwy = [str(r.get('roslina') or ''), str(r.get('tytul') or '')]
    for s in r.get('skladniki') or []:
        n = str(s.get('nazwa') or '') if isinstance(s, dict) else str(s)
        nazwy.append(re.split(r' [–—-] |!', n)[0])
    sd = r.get('stosowanie_i_dawkowanie')
    kiedy = str(sd.get('okolicznosci_stosowania') or '') if isinstance(sd, dict) else ''
    return bool(TRUJACE.search(' | '.join(nazwy)) or NAGLE.search(f"{r.get('tytul') or ''} | {kiedy}"))


def decyzje(data_dir):
    """({odcisk: data zgody}, {odciski odrzuconych}) z data/przetestowane.json (brak pliku = brak decyzji)."""
    path = os.path.join(data_dir, 'przetestowane.json')
    try:
        key = os.path.getmtime(path)
        if _cache.get('key') != (path, key):
            with open(path, encoding='utf-8') as f:
                d = json.load(f)
            _cache.update(key=(path, key), dane=(dict(d.get('przepisy') or {}), set(d.get('odrzucone') or [])))
        return _cache['dane']
    except (OSError, ValueError, AttributeError, TypeError):
        return {}, set()


def podziel(recipes, data_dir):
    """(zwykle, nieprzetestowane). Grozne i odrzucone nie trafiaja do zadnej z list. Dopisuje _sprawdzony / _odcisk."""
    (zgody, odrzucone), zwykle, test = decyzje(data_dir), [], []
    for r in recipes:
        if not od_ai(r):
            zwykle.append(r)
            continue
        o = odcisk(r)
        if o in zgody:
            r['_sprawdzony'] = str(zgody[o] or '')[:10]
            zwykle.append(r)
        elif o not in odrzucone and not grozny(r):
            r['_nieprzetestowany'], r['_odcisk'] = True, o
            test.append(r)
    return zwykle, test


UKRYTE = frozenset(('stosowanie_i_dawkowanie', 'dawkowanie', 'klasyfikacja_dzialania', 'mechanizm_tworzenia', 'wymogi_szamanskie_i_czasowe'))


def do_pokazania(r):
    """Bez dawek i bez zapewnien AI o dzialaniu i bezpieczenstwie. Sklad, kroki i ostrzezenia zostaja."""
    return {k: v for k, v in r.items() if k not in UKRYTE}
