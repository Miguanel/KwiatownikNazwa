# app/routes/plants.py
from flask import Blueprint, render_template, abort, request, flash, redirect, url_for
from flask_login import current_user
from app.models import Comment
from app.extensions import db
from app.utils.helpers import get_plant_data, get_all_plants_list, get_all_therapeutic_keywords, plants_dir
from app.utils.legacy import get_legacy_plant
from app.utils.merged import czesci_generatora, ostrzezenia_generatora
from app.routes.recipes import recipes_for_plant, is_from_web, is_lead
from app.utils.seo import plant_seo
from app.utils.tradycje import tradycje
from app.utils.leki import leki_rosliny, wg_lekow
from app.utils.ochrona import ochrona
from app.utils.surowe import surowe_rosliny
from astro_engine import get_astrological_data

plants_bp = Blueprint('plants', __name__)


@plants_bp.route('/plant/<plant_id>/')
def plant_detail(plant_id):
    plant_data = get_plant_data(plant_id)
    if not plant_data:
        abort(404)

    if current_user.is_authenticated:
        comments = Comment.query.filter(
            (Comment.plant_id == plant_id) &
            ((Comment.is_private == False) | (Comment.user_id == current_user.id))
        ).order_by(Comment.date_posted.desc()).all()
    else:
        comments = Comment.query.filter_by(plant_id=plant_id, is_private=False).order_by(
            Comment.date_posted.desc()).all()

    plant_recipes = recipes_for_plant(plant_id, plant_data.get('nazwa_pl'))
    for r in plant_recipes:
        r['_z_sieci'] = is_from_web(r)
        r['_wzmianka'] = is_lead(r)
    plant_recipes.sort(key=lambda r: r['_wzmianka'])          # pelne przepisy najpierw, wzmianki na koncu
    full_recipes = [r for r in plant_recipes if not r['_wzmianka']]

    legacy = get_legacy_plant(plants_dir(), plant_id)
    return render_template('plant_detail.html', plant=plant_data, plant_id=plant_id, comments=comments,
                           plant_recipes=plant_recipes, legacy=legacy, seo=plant_seo(plant_data, plant_id, bool(full_recipes)),
                           ochrona=ochrona(plant_id), leki=leki_rosliny(plant_id), surowe=surowe_rosliny(plant_id))


@plants_bp.route('/nie-lacz/')
def nie_lacz():
    """Ktore ziola maja ostrzezenie przy danej grupie lekow."""
    return render_template('nie_lacz.html', grupy=wg_lekow())


@plants_bp.route('/tradycje/')
def tradycje_strona():
    """Zwyczaje i wierzenia wedlug swiat i jezyka zrodla."""
    return render_template('tradycje.html', tradycje=tradycje())


def _compare_sources(data, legacy):
    """Skad pochodza informacje o roslinie: plik Kwiatownika, zrodla wiedzy z Siedziby, bibliografia archiwum."""
    out, seen = [], set()

    def add(nazwa, url=None):
        url = url if isinstance(url, str) and url.startswith(('https://', 'http://')) else None
        key = url or nazwa
        if nazwa and key not in seen:
            seen.add(key)
            out.append({'nazwa': nazwa, 'url': url})

    if data.get('_archiwum'):
        add('Archiwum pierwszego Kwiatownika')
    elif not data.get('_siedziba_nowa'):
        add('Kwiatownik – opis zielarski (plik rośliny)')
    wiedza = data.get('wiedza') if isinstance(data.get('wiedza'), dict) else {}
    for z in wiedza.get('zrodla') or []:
        if isinstance(z, dict):
            add(z.get('nazwa') or z.get('url'), z.get('url'))
    if legacy:
        for u in legacy.get('bibliografia') or []:
            add(u.split('/')[2] if u.count('/') >= 2 else u, u)
    return out[:15]


def _compare_row(data, legacy, recipes):
    """Najwazniejsze cechy rosliny do porownywarki (brakujace pola = None)."""
    if not data:
        return None
    zast = data.get('zastosowanie') if isinstance(data.get('zastosowanie'), dict) else {}
    parts = data.get('czesci_rosliny') if isinstance(data.get('czesci_rosliny'), dict) else {}
    barwniki = None
    if legacy:
        barwniki = next((v for k, t, v in legacy['sekcje'] if k == 'barwniki'), None)
        if isinstance(barwniki, dict):
            barwniki = barwniki.get('opis')
    return {
        'nazwa_pl': data.get('nazwa_pl'), 'nazwa_lat': data.get('nazwa_lat'), 'rodzina': data.get('rodzina'),
        'opis': data.get('opis'), 'profil': data.get('profil_energetyczny'), 'wymagania': data.get('wymagania'),
        'czesci': {k: (v.get('wlasciwości') or v.get('wlasciwosci') or '') if isinstance(v, dict) else '' for k, v in parts.items()},
        'medyczne': zast.get('medyczne'), 'rzemieslnicze': zast.get('rzemieslnicze'), 'barwniki': barwniki,
        'interakcje': data.get('interakcje'), 'ostrzezenia': data.get('ostrzezenia'),
        'przepisy': sum(1 for r in recipes if not is_lead(r)), 'archiwum': bool(data.get('_archiwum')),
        'zrodla': _compare_sources(data, legacy),
    }


@plants_bp.route('/porownaj/')
def porownaj():
    """Porownywarka 2-3 roslin (przeniesiona z pierwszego Kwiatownika).
    Strona jest zamrazana do statycznego HTML (freeze.py -> build/), wiec dane WSZYSTKICH roslin trafiaja
    do strony jako JSON, a wybor roslin (?a=&b=&c=) obsluguje JavaScript w przegladarce."""
    rows = {}
    for pid in get_all_plants_list():
        data = get_plant_data(pid)
        if data:
            rows[pid] = _compare_row(data, get_legacy_plant(plants_dir(), pid),
                                     recipes_for_plant(pid, data.get('nazwa_pl')))
    all_plants = sorted(({'id': pid, 'name': r.get('nazwa_pl') or pid} for pid, r in rows.items()),
                        key=lambda p: p['name'])
    return render_template('porownaj.html', all_plants=all_plants, rows=rows)


@plants_bp.route('/paleta/')
def paleta():
    """Paleta Barw Zielarza: dobor ziol do farbowania wlosow wedlug koloru, siwizny, porowatosci i historii wlosa.
    Dane (static/json/paleta.json + paleta_siedziba.json z Siedziby) i obliczenia (static/js/paleta_model.js)
    sa w przegladarce, wiec strona dziala tez w wersji statycznej (freeze.py zapisze ja do build/paleta/)."""
    return render_template('paleta.html')


@plants_bp.route('/farbiarnia/')
def farbiarnia():
    """Farbiarnia: barwienie welny, jedwabiu, bawelny i lnu roslinami - zaprawy, ilosci i przewidywany kolor.
    Dane static/json/farbiarnia.json, obliczenia w przegladarce (static/js/farbiarnia.js)."""
    return render_template('farbiarnia.html')


@plants_bp.route('/zielnik/')
def zielnik():
    """Moj zielnik: rosliny i zbiory uzytkownika (localStorage) + co mozna z nich zrobic (/api/zielnik.json)."""
    return render_template('zielnik.html')


@plants_bp.route('/szukaj_terapeutyczna/', methods=['GET', 'POST'])
def szukaj_terapeutyczna():
    suggestions = get_all_therapeutic_keywords()
    results = []
    query = ""

    if request.method == 'POST':
        query = request.form.get('query', '').lower()
        all_plants_ids = get_all_plants_list()
        for pid in all_plants_ids:
            data = get_plant_data(pid)
            if data and query in str(data).lower():
                results.append(data)

    return render_template('szukaj_terapeutyczna.html', results=results, query=query, suggestions=suggestions)


@plants_bp.route('/gildie/', methods=['GET', 'POST'])
def gildie():
    # Pobieranie astro dla gildii (uproszczone z oryginału)
    lat, lon, city_name = '49.95', '18.38', "Z (Domyślnie)"
    astro = get_astrological_data(lat=lat, lon=lon)
    astro['location'] = city_name

    all_plants_ids = get_all_plants_list()
    all_plants_data = [{'id': pid, 'name': get_plant_data(pid).get('nazwa_pl')} for pid in all_plants_ids if
                       get_plant_data(pid)]
    selected_plant = None
    companions = []

    if request.method == 'POST':
        plant_id = request.form.get('main_plant') or request.form.get('search_query')
        if plant_id and not get_plant_data(plant_id):
            for p in all_plants_data:
                if p['name'].lower() == plant_id.lower():
                    plant_id = p['id']
                    break

        selected_plant = get_plant_data(plant_id)
        if selected_plant:
            raw_companions = selected_plant.get('permakultura', {}).get('gildie', [])
            if isinstance(raw_companions, list):
                for c in raw_companions:
                    base_name = c['nazwa'].split('(')[0].strip()
                    comp_id = next((p['id'] for p in all_plants_data if p['name'].lower() == base_name.lower()), None)
                    companions.append({'nazwa': c['nazwa'], 'rola': c['rola'], 'id': comp_id})

    return render_template('gildie.html', all_plants=all_plants_data, selected_plant=selected_plant,
                           companions=companions, astro=astro)


@plants_bp.route('/generator/', methods=['GET', 'POST'])
def generator():
    all_plants_ids = get_all_plants_list()
    plants_data = []
    all_properties = set()

    for pid in all_plants_ids:
        data = get_plant_data(pid)
        if not data:
            continue
        # czesci reczne (z wiedza z sieci wmontowana przez Siedzibe) + nowe czesci znane tylko z sieci
        parts_info = czesci_generatora(data)
        if not parts_info:
            continue
        # przeciwwskazania + interakcje calej rosliny (z wiedza z sieci, gdy scalona)
        general_warn_str = ostrzezenia_generatora(data)
        for info in parts_info.values():
            if info['props']:
                words = [p.strip().lower() for p in info['props'].replace(',', ' ').split() if len(p) > 3]
                all_properties.update(words)
        plants_data.append({'slug': pid, 'nazwa_pl': data.get('nazwa_pl', 'Nieznana'), 'parts': parts_info,
                            'warnings': general_warn_str})

    plants_data.sort(key=lambda x: x['nazwa_pl'])
    comments = Comment.query.filter_by(plant_id='generator').order_by(Comment.date_posted.desc()).all()

    if request.method == 'POST':
        if current_user.is_authenticated:
            content = request.form.get('content')
            is_private = request.form.get('is_private') == 'on'
            if content:
                new_comment = Comment(content=content, user_id=current_user.id, plant_id='generator',
                                      is_private=is_private)
                db.session.add(new_comment)
                db.session.commit()
                flash('Dodano notatkę do generatora.', 'success')
            return redirect(url_for('plants.generator'))
        else:
            flash('Musisz być zalogowany, aby dodawać notatki.', 'danger')

    return render_template('generator.html', plants=plants_data, suggestions=sorted(list(all_properties)),
                           comments=comments)