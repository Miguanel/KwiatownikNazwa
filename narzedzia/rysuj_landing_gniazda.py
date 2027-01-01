"""Grafiki pixel-art strony /gniazdo/landingpage/ (static/gniazdo/).

Sprite'y ptaka, gniazda, ziaren itd. bierze z programu Gniazdo (KwiatownikGniazdo/assets), resztę rysuje od zera.
Wszystko zapisuje w skali 1:1 (1 piksel rysunku = 1 piksel pliku); strona powiększa je 4 razy bez wygładzania.

Uruchomienie: python narzedzia/rysuj_landing_gniazda.py ../KwiatownikGniazdo/assets   (wymaga: pillow)
Nowy obrazek do animacji: dopisz go do słownika `S` niżej, a w gniazdo.js użyj rys('nazwa', x, y).
"""
import json
import random
import sys
from pathlib import Path

from PIL import Image, ImageDraw

CEL = Path(__file__).resolve().parent.parent / 'static' / 'gniazdo'
INK = '#2a1410'


def nowy(w, h, tlo=(0, 0, 0, 0)):
    return Image.new('RGBA', (w, h), tlo)


def hx(h):
    h = h.lstrip('#')
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4)) + (255,)


def wzor(wiersze, kolory):
    img = nowy(max(map(len, wiersze)), len(wiersze))
    for y, w in enumerate(wiersze):
        for x, z in enumerate(w):
            if z in kolory:
                img.putpixel((x, y), hx(kolory[z]))
    return img


def obrys(img, kolor=INK):
    out, src = nowy(img.width + 2, img.height + 2), nowy(img.width + 2, img.height + 2)
    src.paste(img, (1, 1))
    out.paste(src)
    for x in range(out.width):
        for y in range(out.height):
            if not src.getpixel((x, y))[3] and any(
                    0 <= x + a < out.width and 0 <= y + b < out.height and src.getpixel((x + a, y + b))[3]
                    for a, b in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                out.putpixel((x, y), hx(kolor))
    return out


# --- drzewo -------------------------------------------------------------------
KORA = [hx(k) for k in ('#3d2618', '#54361f', '#6b4428', '#80532f', '#94643a')]


def pien(w=28, h=48):
    """Kafelek pnia: powtarza się w pionie."""
    r, img = random.Random(7), nowy(w, h)
    kol = [2 + (3 < x < 11) + (5 < x < 8) - (x > 18) - (x > 23) for x in range(w)]
    for x in range(w):
        for y in range(h):
            img.putpixel((x, y), KORA[max(0, min(4, kol[x]))])
    for _ in range(46):                                      # bruzdy kory
        x, y, dl, c = r.randint(2, w - 3), r.randint(0, h - 1), r.randint(4, 11), r.choice((-1, -1, 1))
        for k in range(dl):
            img.putpixel((x, (y + k) % h), KORA[max(0, min(4, kol[x] + c))])
    for y in range(h):
        img.putpixel((0, y), hx(INK))
        img.putpixel((w - 1, y), hx(INK))
    return img


def galaz(w=48, h=10):
    """Kafelek gałęzi: powtarza się w poziomie."""
    r, img = random.Random(4), nowy(w, h)
    for y in range(h):
        k = [None, 4, 3, 3, 2, 2, 2, 1, 1, None][y]
        for x in range(w):
            img.putpixel((x, y), hx(INK) if k is None else KORA[k])
    for _ in range(26):
        x, y, dl = r.randint(0, w - 1), r.randint(2, h - 3), r.randint(3, 8)
        for i in range(dl):
            img.putpixel(((x + i) % w, y), KORA[r.choice((1, 2, 4))])
    return img


ZIEL = [hx(k) for k in ('#1c3a26', '#2a5434', '#3b7040', '#559048', '#7fb35a')]


def kepa(w, h, seed, paleta=ZIEL):
    """Kępa liści: kilka kul złożonych z drobnych listków, światło z lewej u góry."""
    r, img = random.Random(seed), nowy(w, h)
    kule = [(r.randint(h // 3, w - h // 3), r.randint(h // 3, h - h // 3), r.randint(h // 4, h // 3)) for _ in range(w // 7 + 2)]
    for cx, cy, p in sorted(kule, key=lambda k: k[1]):
        for x in range(w):
            for y in range(h):
                dx, dy = x - cx, (y - cy) * 1.15
                d = (dx * dx + dy * dy) ** .5
                if d <= p + ((x * 5 + y * 3) % 3 == 0):
                    s = 2.1 - (dx + dy * 1.5) / p * 1.2 + ((x * 3 + y * 5) % 7 < 2) * .9 - ((x * 7 + y * 2) % 5 == 0) * .9
                    img.putpixel((x, y), paleta[max(0, min(4, int(s)))])
    return obrys(img, '#12241a')


def okap(w=128, h=26, seed=2, paleta=ZIEL, gora=True):
    """Pas liści na krawędzi sekcji: powtarza się w poziomie."""
    r, img = random.Random(seed), nowy(w, h)
    kule = [(x + r.randint(-2, 2), r.randint(0, 4), r.randint(8, 15)) for x in range(0, w, 9)]
    for cx, cy, p in kule:
        for x in range(cx - p - 1, cx + p + 2):
            for y in range(h):
                dx, dy = x - cx, y - cy
                d = (dx * dx + dy * dy) ** .5
                if d <= p + ((x * 5 + y * 3) % 3 == 0):
                    s = 2 - (dx + dy) / p + ((x % w * 3 + y * 5) % 7 < 2) * .9 - ((x % w * 7 + y * 2) % 5 == 0) * .9
                    img.putpixel((x % w, y), paleta[max(0, min(4, int(s)))])
    return img if gora else img.transpose(Image.FLIP_TOP_BOTTOM)


def las(w=96, h=96):
    """Ciemne wnętrze lasu (tło sekcji): ledwo widoczne listki."""
    r, img = random.Random(12), nowy(w, h, hx('#183426'))
    for _ in range(70):
        x, y, c = r.randint(0, w), r.randint(0, h), hx(r.choice(('#1c3b2b', '#1c3b2b', '#152e22', '#204331')))
        for a, b in ((0, 0), (1, 0), (2, 0), (1, 1), (0, 1), (1, -1)):
            img.putpixel(((x + a) % w, (y + b) % h), c)
    return img


def trawa(w=128, h=20):
    r, img = random.Random(5), nowy(w, h)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 9, w, h), fill=hx('#3b7040'))
    for x in range(w):
        g = r.randint(2, 9)
        for y in range(g, h):
            img.putpixel((x, y), ZIEL[4 if y == g else 3 if y < g + 3 else 2 if (x * 3 + y) % 5 else 1])
    for x, c in ((9, '#f3e9d2'), (37, '#d9483b'), (61, '#ffd54a'), (88, '#a58adf'), (113, '#f3e9d2')):
        for a, b in ((0, -1), (1, 0), (-1, 0), (0, 1)):
            img.putpixel((x + a, 5 + b), hx(c))
        img.putpixel((x, 5), hx('#ffd54a' if c != '#ffd54a' else '#94643a'))
        for y in range(7, 12):
            img.putpixel((x, y), ZIEL[1])
    return img


def ziemia(w=96, h=96):
    r, img = random.Random(9), nowy(w, h, hx('#2f1d14'))
    for _ in range(110):
        x, y, c = r.randint(0, w), r.randint(0, h), hx(r.choice(('#372318', '#372318', '#29190f', '#3f291c')))
        for a, b in ((0, 0), (1, 0), (2, 0), (0, 1), (1, 1)):
            img.putpixel(((x + a) % w, (y + b) % h), c)
    return img


def kora(w=96, h=96):
    """Ciemne wnętrze pnia (tło sekcji ze zrzutami)."""
    r, img = random.Random(3), nowy(w, h, hx('#2e1c11'))
    for _ in range(60):
        x, y, dl, c = r.randint(0, w), r.randint(0, h), r.randint(8, 30), hx(r.choice(('#352114', '#352114', '#28180e', '#3c2617')))
        for k in range(dl):
            img.putpixel((x % w, (y + k) % h), c)
    return img


def korzenie(w=220, h=54):
    """Korzenie wychodzące z pnia (szerokość pnia 28 na środku)."""
    r, img = random.Random(21), nowy(w, h)

    def korzen(x, y, vx, vy, g):
        while g > .8 and 0 <= y < h - 1 and 2 < x < w - 3:
            for a in range(int(-g / 2), int(g / 2) + 1):
                for b in range(max(1, int(g / 3))):
                    X, Y = int(x + a), int(y + b)
                    if 0 <= X < w and 0 <= Y < h:
                        img.putpixel((X, Y), KORA[3 if a < -g / 5 else 2 if a < g / 4 else 1])
            x, y = x + vx, y + vy
            vx += r.uniform(-.16, .16)
            vy = max(.12, vy + r.uniform(-.09, .09))
            g -= .11
            if g > 2.5 and r.random() < .05:
                korzen(x, y, -vx * .8, vy + .3, g * .6)
    for vx, vy, g in ((-1.5, .35, 11), (1.5, .4, 11), (-.8, .7, 10), (.75, .8, 10), (0, 1, 9)):
        korzen(w / 2 + vx * 5, 0, vx, vy, g)
    return obrys(img).crop((1, 1, w + 1, h + 1))


# --- przedmioty ----------------------------------------------------------------
def kartka(seed, w=22, h=28, pismo='obce'):
    r, img = random.Random(seed), nowy(w, h)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, w - 1, h - 1), fill=hx('#f3e9d2'), outline=hx(INK))
    d.rectangle((1, h - 3, w - 2, h - 2), fill=hx('#d8c9a3'))
    d.rectangle((1, 1, w - 2, 3), fill=hx('#4a6b3a'))
    for y in range(6, h - 5, 4):
        x = 3
        while x < w - 4:
            if pismo == 'obce':                              # gęste znaczki 3x3
                for a in range(3):
                    for b in range(3):
                        if r.random() < .6 and x + a < w - 2:
                            img.putpixel((x + a, y + b), hx('#5f4a3a'))
                x += 4
            else:                                            # wyrazy
                n = r.randint(2, 5)
                for a in range(n):
                    if x + a < w - 2:
                        img.putpixel((x + a, y + 1), hx('#5f4a3a'))
                x += n + 1
    return img


def chata():
    """Siedziba: chatka z oknem."""
    img = nowy(46, 42)
    d = ImageDraw.Draw(img)
    d.rectangle((6, 20, 39, 40), fill=KORA[3], outline=hx(INK))
    for y in range(23, 40, 4):
        d.line((7, y, 38, y), fill=KORA[1])
    d.rectangle((31, 4, 35, 14), fill=hx('#8a8078'), outline=hx(INK))
    for i in range(17):                                      # strzecha
        c = ('#c49a6c', '#a7774d', '#b5885b')[i % 3]
        d.line((22 - i * 1.25 - 1, 4 + i, 23 + i * 1.25, 4 + i), fill=hx(c))
        img.putpixel((max(0, int(22 - i * 1.25 - 2)), 4 + i), hx(INK))
        img.putpixel((min(45, int(24 + i * 1.25)), 4 + i), hx(INK))
    d.line((1, 21, 44, 21), fill=hx(INK))
    d.rectangle((21, 27, 28, 40), fill=KORA[1], outline=hx(INK))
    img.putpixel((26, 34), hx('#d9a92e'))
    d.rectangle((10, 26, 17, 33), fill=hx('#3b3f58'), outline=hx(INK))
    return img


def swiatlo():
    img = nowy(6, 6, hx('#ffd54a'))
    for i in range(6):
        img.putpixel((3, i), hx(INK))
        img.putpixel((i, 3), hx(INK))
    return img


def kosz():
    return obrys(wzor(['jjjjjjjjjjjj', 'dddddddddddd', '.jdjdjdjdjd.', '.djdjdjdjdj.', '.jdjdjdjdjd.', '..djdjdjdj..', '..jdjdjdjd..'],
                      {'j': '#a7774d', 'd': '#5a3820'}))


S = {
    'stempel': obrys(wzor(['...rr...', '..rRrr..', '..rrrr..', '...rr...', '...rr...', '..bbbb..', 'bbbbbbbb', 'dddddddd'],
                          {'r': '#b3261e', 'R': '#e8685e', 'b': '#a7774d', 'd': '#5a3820'})),
    'tak': wzor(['......G', '.....GG', 'G...GG.', 'GG.GG..', '.GGG...', '..G....'], {'G': '#2f8a3a'}),
    'nie': wzor(['R...R', '.R.R.', '..R..', '.R.R.', 'R...R'], {'R': '#b3261e'}),
    'ziarno_duze': obrys(wzor(['...jjjj...', '.jjjJzzzz.', 'jjJJzzzzzz', 'jJzzzzzzzd', 'zzzzzzzzdd', '.zzzzzddd.', '...dddd...'],
                              {'j': '#fff1a8', 'J': '#f2cf5c', 'z': '#e0b43c', 'd': '#a87c1e'})),
    'kielek_1': wzor(['..g', '.g.', '.g.'], {'g': '#559048'}),
    'kielek_2': wzor(['gG...G', '.gG.Gg', '..ggg.', '...g..', '...g..'], {'g': '#3f8f3a', 'G': '#7ccf5a'}),
    'kielek_3': wzor(['GGG.....GG', 'gGGG...GGg', '.ggGG.GGg.', '...gg.gg..', '....ggg...', '.....g....', '.....g....', '.....g....'],
                     {'g': '#3f8f3a', 'G': '#7ccf5a'}),
    'kwiat_1k': wzor(['....', '.gg.', '.gg.', '..g.', '..g.'], {'g': '#3f8f3a'}),
    'kwiat_2k': wzor(['..RR..', '.RrrR.', '..RR..', '..g...', '.gg...', '..gg..', '..g...'], {'R': '#d9483b', 'r': '#8c171a', 'g': '#3f8f3a'}),
    'kwiat_3k': wzor(['..RR.RR..', '.RRRRRRR.', '.RrYYrRR.', 'RRYYYYrRR', '.RrYYrRR.', '.RRRRRRR.', '..RR.RR..', '....g....', '.gg.g....', '..ggg.gg.',
                     '....ggg..', '....g....'], {'R': '#d9483b', 'r': '#8c171a', 'Y': '#ffd54a', 'g': '#3f8f3a'}),
    'chmura_1': wzor(['......wwww......', '...wwwwwwww.....', '..wwwwwwwwwwww..', 'wwwwwwwwwwwwwwww', '.cccccccccccccc.'], {'w': '#ffffff', 'c': '#d5e6e4'}),
    'chmura_2': wzor(['.....wwwww..........', '...wwwwwwwww.www....', '.wwwwwwwwwwwwwwwww..', 'wwwwwwwwwwwwwwwwwwww', '..cccccccccccccccc..'], {'w': '#ffffff', 'c': '#d5e6e4'}),
    'dym': wzor(['.ww.', 'wwww', 'wwww', '.ww.'], {'w': '#cfc8bd'}),
    'chata': chata(), 'swiatlo': swiatlo(), 'kosz': kosz(),
    'str_1': kartka(1), 'str_2': kartka(2), 'str_3': kartka(3), 'str_pl': kartka(4, pismo='nasze'),
    'kepa_1': kepa(44, 24, 1), 'kepa_2': kepa(34, 20, 6), 'kepa_3': kepa(24, 15, 9),
    'pien': pien(), 'galaz': galaz(),
}
Z_PROGRAMU = [f'{a}_px_{i}' for a in ('ptak', 'ptak_zimorodek', 'ptak_kruk', 'ptak_zloty') for i in range(3)] + [
    f'{a}_px_{i}' for a in ('gniazdo', 'gniazdo_zimowe', 'gniazdo_zlote', 'motyl', 'platek', 'lampki') for i in range(2)] + [
    'kwiat_px_0', 'kwiat_px_1', 'kwiat_px_2', 'ziarno_px', 'ziarno_px_t', 'worek_px', 'swietlik_px', 'iskra_px_0', 'iskra_px_1']


def natywny(plik, skala=4):
    a = Image.open(plik).convert('RGBA')
    return a.resize((a.width // skala, a.height // skala), Image.NEAREST)


def main():
    zrodlo = Path(sys.argv[1])
    CEL.mkdir(parents=True, exist_ok=True)
    for n in Z_PROGRAMU:
        S[n.replace('_px', '')] = natywny(zrodlo / f'{n}.png')
    x = y = rzad = 0
    atlas, opis = nowy(256, 512), {}
    for n, a in sorted(S.items(), key=lambda p: -p[1].height):
        if x + a.width > 256:
            x, y, rzad = 0, y + rzad + 1, 0
        atlas.paste(a, (x, y))
        opis[n] = [x, y, a.width, a.height]
        x, rzad = x + a.width + 1, max(rzad, a.height)
    atlas.crop((0, 0, 256, y + rzad)).save(CEL / 'atlas.png', optimize=True)
    (CEL / 'atlas.json').write_text(json.dumps(opis, separators=(',', ':')), encoding='utf-8')
    kafle = {'pien': S['pien'], 'galaz': S['galaz'], 'okap': okap(), 'las': las(), 'trawa': trawa(), 'ziemia': ziemia(), 'kora': kora(), 'korzenie': korzenie(),
             'okap_dol': okap(seed=5, paleta=[hx(k) for k in ('#122a1d', '#183426', '#1e4030', '#26503a', '#2f6045')], gora=False)}
    pap = natywny(zrodlo / 'papirus_px.png').crop((8, 12, 72, 100))
    kafle |= {'papirus': pap, 'przycisk': natywny(zrodlo / 'przycisk_px.png'), 'przycisk_aktywny': natywny(zrodlo / 'przycisk_px_aktywny.png'),
              'belka': natywny(zrodlo / 'belka_px.png'), 'haft': natywny(zrodlo / 'haft_jasny.png', 3)}
    for n in ('ptak_0', 'ptak_zimorodek_0', 'ptak_kruk_0', 'ptak_zloty_0', 'gniazdo_0', 'gniazdo_zimowe_0', 'gniazdo_zlote_0', 'motyl_0', 'ziarno_t', 'worek'):
        kafle['ikona_' + n] = S[n]
    for n in ('snieg_ikona', 'swietliki_ikona', 'lampki_ikona'):
        kafle['ikona_' + n.split('_')[0]] = natywny(zrodlo / f'{n}_px.png')
    for n, a in kafle.items():
        a.save(CEL / f'{n}.png', optimize=True)
    print('zapisano', len(kafle) + 1, 'obrazków w', CEL)


if __name__ == '__main__':
    main()
