# app/utils/helpers.py
import os
import json
import re
from flask import current_app
from app.utils.legacy import legacy_as_plant, legacy_only_ids
from app.utils.nieprzetestowane import podziel
from app.utils.recipe_store import load_recipes, store_files


def plants_dir():
    return os.path.join(current_app.root_path, '..', 'data', 'plants')

def normalize_slug(text):
    accents = {'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z'}
    text = text.lower().replace(" ", "_")
    for char, replacement in accents.items():
        text = text.replace(char, replacement)
    return text

def get_plant_data(pid):
    slug = normalize_slug(pid)
    # Korzystamy z root_path aplikacji, aby zawsze trafiać w dobry folder
    path = os.path.join(current_app.root_path, '..', 'data', 'plants', f'{slug}.json')

    if not os.path.exists(path) or os.path.getsize(path) == 0:
        # roslina tylko w archiwum pierwszego Kwiatownika (data/plants/<kategoria>/)
        return legacy_as_plant(plants_dir(), slug)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError:
        return None
    if isinstance(data, dict) and not data.get('nazwa_pl'):
        data['nazwa_pl'] = _nazwa_zastepcza(data, slug)
    return data

def _nazwa_zastepcza(data, slug):
    """Plik rosliny bez 'nazwa_pl' (np. swierzabek_bulwiasty.json z Siedziby): bierzemy polska nazwe
    z 'nazwa_zbioru' (ostatnia pozycja pasujaca do sluga), a w ostatecznosci slug z wielka litera."""
    for n in reversed(data.get('nazwa_zbioru') or []):
        if isinstance(n, str) and normalize_slug(n.strip()) == slug:
            return n.strip()
    return slug.replace('_', ' ').capitalize()

def get_all_plants_list():
    folder = os.path.join(current_app.root_path, '..', 'data', 'plants')
    if not os.path.exists(folder):
        return []
    ids = [f.replace('.json', '') for f in os.listdir(folder) if f.endswith('.json')]
    return ids + [pid for pid in legacy_only_ids(folder) if pid not in ids]

def recipes_dir():
    return os.path.join(current_app.root_path, '..', 'data', 'przepisy')

_aliasy = {'key': None, 'map': {}}


def _plant_id_aliases(valid):
    """id z wnetrza JSON-a rosliny -> nazwa pliku, gdy sie roznia (np. "modrzejec_kampechianski" ->
    modrzejec_kampechanski). Liczone raz na zmiane listy roslin."""
    folder = plants_dir()
    key = tuple(sorted(valid))
    if key != _aliasy['key']:
        out = {}
        for pid in valid:
            path = os.path.join(folder, f'{pid}.json')
            if not os.path.exists(path):
                continue
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    d = json.load(f)
            except (OSError, ValueError):
                continue
            inner = d.get('id') if isinstance(d, dict) else None
            if isinstance(inner, str) and inner and inner != pid and inner not in valid:
                out[inner] = pid
        _aliasy.update(key=key, map=out)
    return _aliasy['map']


def get_all_recipes(nieprzetestowane=False):
    """Przepisy z magazynu data/przepisy: najnowszy plik z kazdej serii <seria>_<data>.json (app/utils/recipe_store.py).
    "slug" przepisu wskazuje strone rosliny (/plant/<slug>/) - poprawiany na nazwe pliku rosliny, a gdy takiej
    rosliny nie ma w Kwiatowniku, usuwany (przepis pokazuje wtedy sama nazwe rosliny, bez martwego linku).
    Przepisy lecznicze od AI, ktorych nikt nie sprawdzil, sa tylko z nieprzetestowane=True (na koncu listy) -
    app/utils/nieprzetestowane.py."""
    recipes, test = podziel(load_recipes(recipes_dir()), os.path.join(current_app.root_path, '..', 'data'))
    if nieprzetestowane:
        recipes = recipes + test
    valid = set(get_all_plants_list())
    aliases = _plant_id_aliases(valid)
    for r in recipes:
        s = r.get('slug')
        if s and s not in valid:
            if s in aliases:
                r['slug'] = aliases[s]
            else:
                r.pop('slug', None)
    return recipes

def get_recipe_store_files():
    return store_files(recipes_dir())

def get_all_therapeutic_keywords():
    all_plants_ids = get_all_plants_list()
    keywords = set()
    for pid in all_plants_ids:
        data = get_plant_data(pid)
        if not data or not isinstance(data, dict):
            continue
        try:
            # czesci reczne + czesci z sieci (Siedziba Kwiatownika), z wiedza wmontowana w ich dzialanie
            from app.utils.merged import czesci_generatora
            for czesc in czesci_generatora(data).values():
                wlasciwosci = czesc.get('props') or ''
                words = [w.strip().lower() for w in wlasciwosci.replace(',', ' ').replace('.', ' ').split()]
                keywords.update(words)
            zastosowanie = data.get('zastosowanie', {})
            if isinstance(zastosowanie, dict):
                medyczne = zastosowanie.get('medyczne', '')
                if isinstance(medyczne, str):
                    med_words = [w.strip().lower() for w in medyczne.replace(',', ' ').replace('.', ' ').split()]
                    keywords.update(med_words)
        except Exception:
            continue
    return sorted([word for word in keywords if len(word) > 3])