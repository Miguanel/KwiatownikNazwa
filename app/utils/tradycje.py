"""Tradycje (data/tradycje.json, zapisuje Siedziba): zwyczaje i wierzenia ze zrodlem, wedlug swiat i jezyka zrodla."""
import json
import os

from flask import current_app

JEZYKI = {'pl': 'polskie', 'de': 'niemieckie', 'en': 'angielskie', 'ja': 'japońskie', 'zh': 'chińskie', 'ru': 'rosyjskie', 'uk': 'ukraińskie',
          'fr': 'francuskie', 'cs': 'czeskie', 'sk': 'słowackie', 'es': 'hiszpańskie', 'pt': 'portugalskie', 'it': 'włoskie', 'nl': 'niderlandzkie',
          'hu': 'węgierskie', 'lt': 'litewskie', 'et': 'estońskie', 'bg': 'bułgarskie', 'ko': 'koreańskie', 'sv': 'szwedzkie', 'ro': 'rumuńskie'}


def tradycje():
    """{'swieta': [{nazwa, wpisy}], 'jezyki': [{jezyk, nazwa, wpisy}]}; brak pliku = puste listy."""
    try:
        with open(os.path.join(current_app.root_path, '..', 'data', 'tradycje.json'), encoding='utf-8') as f:
            d = json.load(f)
        return {'swieta': d.get('swieta') or [],
                'jezyki': [{**g, 'nazwa': JEZYKI.get(g['jezyk'], 'inne (' + g['jezyk'] + ')')} for g in d.get('jezyki') or []]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {'swieta': [], 'jezyki': []}
