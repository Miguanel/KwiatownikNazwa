/* Diagram logiki Gniazda: pokaz krok po kroku i ten sam diagram w trybie edycji.
   Dane: {kroki:[{id,x,y,typ,gdzie,tekst,opis}], linie:[{z,do,tekst}]}, domyślnie z data/gniazdo_diagram.json.
   Poprawka z panelu admina otwiera się adresem #diagram=<base64url>. Teksty wstawiamy wyłącznie przez textContent. */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s), D = JSON.parse($('#dane').textContent);
  const ramka = $('#diagram'), mapa = $('#d-mapa'), plansza = $('#d-plansza'), opis = $('#d-opis'), wyslij = $('#d-wyslij');
  const SVG = 'http://www.w3.org/2000/svg', SIATKA = 8, SZER = 216, KLUCZ = 'kw_gniazdo_diagram';
  const GDZIE = { komputer: 'Twój komputer', siedziba: 'Siedziba', strona: 'kwiatownik.com' };
  const kopia = (d) => JSON.parse(JSON.stringify(d));
  const el = (t, k, tekst) => { const e = document.createElement(t); if (k) e.className = k; if (tekst !== undefined) e.textContent = tekst; return e; };
  const spokoj = () => matchMedia('(prefers-reduced-motion: reduce)').matches || $('#pauza').getAttribute('aria-pressed') === 'true';
  const nasz = D.diagram;
  const wstep = $('#d-wstep').textContent;
  let d = kopia(nasz), wzor = null, obcy = false, edycja = false, wyb = null, lacze = null, cofnij = [], elementy = new Map();
  let trasa = [], gdzie = -1, gra = 0;

  /* --- sprawdzenie i zapis szkicu --- */
  function poprawny(x) {
    if (!x || !Array.isArray(x.kroki) || !Array.isArray(x.linie) || !x.kroki.length || x.kroki.length > 60 || x.linie.length > 120) return null;
    const id = new Set(), liczba = (n) => Math.max(0, Math.min(6000, Math.round(+n || 0)));
    const kroki = x.kroki.map((k) => { id.add(String(k.id)); return { id: String(k.id), x: liczba(k.x), y: liczba(k.y), typ: k.typ === 'pytanie' ? 'pytanie' : 'krok', gdzie: GDZIE[k.gdzie] ? k.gdzie : 'komputer', tekst: String(k.tekst || '').slice(0, 80), opis: String(k.opis || '').slice(0, 500) }; });
    if (id.size !== kroki.length || x.linie.some((l) => !id.has(l.z) || !id.has(l.do))) return null;
    return { kroki, linie: x.linie.map((l) => ({ z: l.z, do: l.do, tekst: String(l.tekst || '').slice(0, 30) })) };
  }
  const szkic = {
    wez() { try { return poprawny(JSON.parse(localStorage.getItem(KLUCZ))); } catch (e) { return null; } },
    zapisz() { if (obcy) return; try { localStorage.setItem(KLUCZ, JSON.stringify(d)); } catch (e) { /* tryb prywatny */ } },
    usun() { if (obcy) return; try { localStorage.removeItem(KLUCZ); } catch (e) { /* tryb prywatny */ } }
  };
  function zHasha() {
    const m = /^#diagram=([\w-]+)$/.exec(location.hash); if (!m) return null;
    try { const b = atob(m[1].replace(/-/g, '+').replace(/_/g, '/')); return poprawny(JSON.parse(new TextDecoder().decode(Uint8Array.from(b, (z) => z.charCodeAt(0))))); } catch (e) { return null; }
  }

  /* --- linie --- */
  const pudlo = (k) => { const e = elementy.get(k.id); return { x: k.x, y: k.y, w: SZER, h: e ? e.offsetHeight : 80 }; };
  function droga(l) {
    const a = pudlo(krok(l.z)), b = pudlo(krok(l.do));
    const ax = a.x + a.w / 2, ay = a.y + a.h / 2, bx = b.x + b.w / 2, by = b.y + b.h / 2;
    const para = d.linie.some((m) => m.z === l.do && m.do === l.z), o = para ? (l.z < l.do ? -16 : 16) : 0;
    const P = bx > ax ? 1 : -1, W = by > ay ? 1 : -1;
    if (Math.abs(by - ay) < Math.min(a.h, b.h) / 2 - 4 && Math.abs(bx - ax) > SZER) { const y = (ay + by) / 2 + o; return [[ax + P * a.w / 2, y], [bx - P * b.w / 2, y]]; }
    if (Math.abs(bx - ax) < SZER / 2) { const x = (ax + bx) / 2 + o; return [[x, ay + W * a.h / 2], [x, by - W * b.h / 2]]; }
    return [[ax + P * a.w / 2, ay], [bx + o, ay], [bx + o, by - W * b.h / 2]];
  }
  function grot([x0, y0], [x, y]) {                    // schodkowa strzałka z pikseli 4 px
    const poz = Math.abs(x - x0) > Math.abs(y - y0), s = poz ? Math.sign(x - x0) : Math.sign(y - y0);
    let p = '';
    [[0, 2], [4, 4], [8, 8], [12, 12]].forEach(([c, r]) => { p += poz ? `M${x - s * c} ${y - r}h${-s * 4}v${2 * r}h${s * 4}z` : `M${x - r} ${y - s * c}v${-s * 4}h${2 * r}v${s * 4}z`; });
    return p;
  }
  const krok = (id) => d.kroki.find((k) => k.id === id);
  function srodek(t) {                                 // miejsce na podpis: środek pierwszego odcinka
    const [a, b] = t, dl = Math.abs(b[0] - a[0]) + Math.abs(b[1] - a[1]), v = t.length > 2 ? Math.min(.5, 44 / dl) : .46;
    return [a[0] + (b[0] - a[0]) * v, a[1] + (b[1] - a[1]) * v];
  }
  function rysujLinie() {
    const svg = $('svg', plansza) || plansza.appendChild(document.createElementNS(SVG, 'svg'));
    svg.textContent = ''; svg.setAttribute('aria-hidden', 'true');
    plansza.querySelectorAll('.etyk').forEach((e) => e.remove());
    d.linie.forEach((l, i) => {
      const t = droga(l), klasa = wyb === l ? 'wyb' : trasa[gdzie - 1] === l ? 'szla' : '';
      const p = document.createElementNS(SVG, 'path'), g = document.createElementNS(SVG, 'path');
      p.setAttribute('d', 'M' + t.map((q) => q.map(Math.round).join(' ')).join('L')); p.setAttribute('class', klasa);
      g.setAttribute('d', grot(t[t.length - 2].map(Math.round), t[t.length - 1].map(Math.round))); g.setAttribute('class', 'grot ' + klasa);
      svg.append(p, g);
      if (!l.tekst && !edycja) return;
      const [x, y] = srodek(t), e = el(edycja ? 'button' : 'span', 'etyk' + (l.tekst ? '' : ' pusta') + (wyb === l ? ' wyb' : ''), l.tekst || '');
      e.style.left = x + 'px'; e.style.top = y + 'px';
      if (edycja) { e.type = 'button'; e.setAttribute('aria-label', `Linia: ${krok(l.z).tekst} do ${krok(l.do).tekst}${l.tekst ? ', ' + l.tekst : ''}`); e.addEventListener('click', () => wybierz(l)); }
      plansza.append(e);
    });
  }

  /* --- rysowanie całości --- */
  const rozny = (k) => { if (!wzor) return false; const o = wzor.kroki.find((x) => x.id === k.id); return !o || ['tekst', 'opis', 'typ', 'gdzie'].some((p) => o[p] !== k[p]); };
  function rysuj() {
    const fokus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.id : null;
    plansza.textContent = ''; elementy = new Map();
    let w = 0, h = 0;
    d.kroki.forEach((k) => {
      const e = el('button', `krok ${k.typ} m-${k.gdzie}`, k.tekst || '(pusty krok)'); e.type = 'button'; e.dataset.id = k.id;
      e.style.left = k.x + 'px'; e.style.top = k.y + 'px';
      e.classList.toggle('wyb', wyb === k || lacze === k.id); e.classList.toggle('zmiana', rozny(k));
      plansza.append(e); elementy.set(k.id, e);
      w = Math.max(w, k.x + SZER); h = Math.max(h, k.y + e.offsetHeight);
    });
    plansza.style.width = w + (edycja ? 160 : 0) + 'px'; plansza.style.height = h + (edycja ? 120 : 0) + 'px';
    rysujLinie();
    if (fokus && elementy.has(fokus)) elementy.get(fokus).focus({ preventScroll: true });
  }
  function pokazNaMapie(k) {
    const e = elementy.get(k.id).getBoundingClientRect(), m = mapa.getBoundingClientRect();
    if (e.left < m.left + 20 || e.right > m.right - 20 || e.top < m.top + 20 || e.bottom > m.bottom - 20)
      mapa.scrollBy({ left: (e.left + e.right - m.left - m.right) / 2, top: (e.top + e.bottom - m.top - m.bottom) / 2, behavior: spokoj() ? 'auto' : 'smooth' });
  }

  /* --- pokaz --- */
  function policzTrase() {                             // główna droga: odpowiedzi „tak”, aż skończą się nowe kroki
    trasa = [d.kroki[0]]; const byly = new Set([d.kroki[0].id]);
    for (;;) {
      const t = trasa[trasa.length - 1], dalej = d.linie.filter((l) => l.z === t.id && !byly.has(l.do));
      const l = dalej.find((x) => x.tekst.toLowerCase() === 'tak') || dalej.find((x) => x.tekst.toLowerCase() !== 'nie');
      if (!l) return; trasa.push(l, krok(l.do)); byly.add(l.do);
    }
  }
  function opisz(k) {
    opis.textContent = '';
    opis.append(el('h3', '', k ? k.tekst : 'Kliknij krok albo Odtwórz'), el('p', '', k ? k.opis || GDZIE[k.gdzie] : 'Tutaj zobaczysz, co Gniazdo robi w danym miejscu.'));
  }
  function stan(i) { gdzie = i; wyb = trasa[i] || null; rysuj(); if (wyb) { opisz(wyb); pokazNaMapie(wyb); } $('#d-wstecz').disabled = i <= 0; $('#d-dalej').disabled = i >= trasa.length - 1; }
  function zatrzymaj() { gra++; $('#d-graj').textContent = 'Odtwórz'; const p = $('#lotnik'); if (p) p.remove(); }
  const czekaj = (ms) => new Promise((r) => setTimeout(r, ms));
  async function przelec(l, nr) {
    if (spokoj()) return;
    const t = droga(l), p = el('img'); p.id = 'lotnik'; p.src = D.ptak; p.alt = ''; plansza.append(p);
    for (let i = 1; i < t.length; i++) {
      const [a, b] = [t[i - 1], t[i]], dl = Math.hypot(b[0] - a[0], b[1] - a[1]), n = Math.max(2, Math.round(dl / 14));
      for (let k = 0; k <= n && nr === gra; k++) {
        p.style.left = a[0] + (b[0] - a[0]) * k / n + 'px'; p.style.top = a[1] + (b[1] - a[1]) * k / n - (k % 4 < 2 ? 4 : 0) + 'px';
        if (b[0] !== a[0]) p.style.transform = b[0] < a[0] ? 'scaleX(-1)' : '';
        await czekaj(60);
      }
    }
    p.remove();
  }
  async function graj() {
    if ($('#d-graj').textContent === 'Zatrzymaj') { zatrzymaj(); return; }
    zatrzymaj(); const nr = gra; $('#d-graj').textContent = 'Zatrzymaj';
    if (gdzie < 0 || gdzie >= trasa.length - 1) stan(0);
    while (nr === gra) {
      await czekaj(1500 + (wyb ? wyb.opis.length * 28 : 0)); if (nr !== gra) return;
      if (gdzie >= trasa.length - 1) break;
      await przelec(trasa[gdzie + 1], nr); if (nr !== gra) return;
      stan(gdzie + 2);
    }
    zatrzymaj();
  }

  /* --- edycja --- */
  const zapamietaj = () => { cofnij.push(JSON.stringify(d)); if (cofnij.length > 60) cofnij.shift(); };
  function zmienione() { szkic.zapisz(); rysuj(); $('[data-d=cofnij]').disabled = !cofnij.length; $('[data-d=usun]').disabled = !wyb; }
  function wybierz(co) { wyb = co; lacze = null; ramka.classList.remove('lacze'); $('[data-d=linia]').setAttribute('aria-pressed', 'false'); rysuj(); formularz(); $('[data-d=usun]').disabled = !wyb; }
  function pole(podpis, e, klasa) { const l = el('label', klasa || '', podpis); l.append(e); return l; }
  function wpis(ob, nazwa, maks, duze) {
    const e = el(duze ? 'textarea' : 'input'); e.maxLength = maks; e.value = ob[nazwa]; if (duze) e.rows = 2;
    let pierwszy = true;
    e.addEventListener('input', () => { if (pierwszy) { zapamietaj(); pierwszy = false; } ob[nazwa] = e.value; zmienione(); });
    return e;
  }
  function lista(ob, nazwa, opcje) {
    const e = el('select'); Object.entries(opcje).forEach(([w, t]) => { const o = el('option', '', t); o.value = w; o.selected = ob[nazwa] === w; e.append(o); });
    e.addEventListener('change', () => { zapamietaj(); ob[nazwa] = e.value; zmienione(); }); return e;
  }
  function formularz(info) {
    opis.textContent = '';
    if (lacze !== null || info) { opis.append(el('h3', '', 'Rysujesz linię'), el('p', '', info || (lacze ? `Teraz kliknij krok, do którego prowadzi „${krok(lacze).tekst}”.` : 'Kliknij krok, od którego zaczyna się linia.'))); return; }
    if (!wyb) { opis.append(el('h3', '', 'Edytujesz diagram'), el('p', '', 'Przeciągnij krok, żeby go przesunąć. Kliknij krok albo ciemną kostkę na linii, żeby zmienić tekst. Strona u innych się nie zmieni: wyślij poprawkę, a twórca ją przejrzy.')); return; }
    const p = el('div', 'pola');
    if (wyb.id) p.append(pole('Tekst kroku', wpis(wyb, 'tekst', 80), 'cale'), pole('Wyjaśnienie', wpis(wyb, 'opis', 500, true), 'cale'), pole('Rodzaj', lista(wyb, 'typ', { krok: 'Krok', pytanie: 'Pytanie' })), pole('Gdzie to się dzieje', lista(wyb, 'gdzie', GDZIE)));
    else p.append(pole('Podpis linii, na przykład tak albo nie', wpis(wyb, 'tekst', 30), 'cale'));
    opis.append(el('h3', '', wyb.id ? 'Wybrany krok' : `Linia: ${krok(wyb.z).tekst} do ${krok(wyb.do).tekst}`), p);
  }
  function klikKroku(k) {
    if (!edycja) { zatrzymaj(); const i = trasa.indexOf(k); if (i >= 0) stan(i); else { gdzie = -1; wyb = k; rysuj(); opisz(k); } return; }
    if (lacze === null) { wybierz(k); return; }
    if (!lacze) { lacze = k.id; rysuj(); formularz(); return; }
    if (lacze === k.id) return;
    if (d.linie.some((l) => l.z === lacze && l.do === k.id)) { formularz('Ta linia już jest. Kliknij inny krok.'); return; }
    if (d.linie.length >= 120) { formularz('Diagram ma już 120 linii. Usuń którąś, żeby dodać nową.'); return; }
    zapamietaj(); const l = { z: lacze, do: k.id, tekst: '' }; d.linie.push(l); wybierz(l); zmienione();
  }
  function dodaj(typ) {
    if (d.kroki.length >= 60) { opis.textContent = ''; opis.append(el('h3', '', 'Diagram jest pełny'), el('p', '', 'Mieści 60 kroków. Usuń któryś, żeby dodać nowy.')); return; }
    zapamietaj();
    const skala = plansza.getBoundingClientRect().width / plansza.offsetWidth || 1, m = mapa.getBoundingClientRect(), q = plansza.getBoundingClientRect();
    let x = ((m.left + m.right) / 2 - q.left) / skala - SZER / 2, y = ((m.top + Math.min(m.bottom, innerHeight)) / 2 - q.top) / skala - 40;
    if (wyb && wyb.id) { x = wyb.x; y = wyb.y + 136; }
    x = Math.max(0, Math.round(x / SIATKA) * SIATKA); y = Math.max(0, Math.round(y / SIATKA) * SIATKA);
    while (d.kroki.some((k) => Math.abs(k.x - x) < 24 && Math.abs(k.y - y) < 24)) { x += 24; y += 24; }
    let n = 1; while (krok('nowy_' + n)) n++;
    const k = { id: 'nowy_' + n, x, y, typ, gdzie: wyb && wyb.id ? wyb.gdzie : 'komputer', tekst: typ === 'krok' ? 'Nowy krok' : 'Nowe pytanie?', opis: '' };
    d.kroki.push(k); wybierz(k); zmienione(); pokazNaMapie(k); const i = $('input', opis); i.focus({ preventScroll: true }); i.select();
  }
  function usun() {
    if (!wyb) return;
    if (wyb.id && d.kroki.length === 1) return;
    zapamietaj();
    if (wyb.id) { d.kroki = d.kroki.filter((k) => k !== wyb); d.linie = d.linie.filter((l) => l.z !== wyb.id && l.do !== wyb.id); } else d.linie = d.linie.filter((l) => l !== wyb);
    wybierz(null); zmienione();
  }
  const AKCJE = {
    krok: () => dodaj('krok'), pytanie: () => dodaj('pytanie'), usun,
    linia: () => { if (lacze !== null) { wybierz(wyb); return; } lacze = wyb && wyb.id ? wyb.id : ''; wyb = null; ramka.classList.add('lacze'); $('[data-d=linia]').setAttribute('aria-pressed', 'true'); rysuj(); formularz(); },
    cofnij: () => { if (!cofnij.length) return; d = JSON.parse(cofnij.pop()); wybierz(null); zmienione(); },
    nowo: () => { zapamietaj(); d = kopia(nasz); wybierz(null); zmienione(); szkic.usun(); },
    koniec: () => tryb(false)
  };
  function tryb(wl) {
    zatrzymaj(); edycja = wl; wyb = null; lacze = null; gdzie = -1;
    ramka.classList.toggle('edycja', wl); ramka.classList.remove('nasz'); ramka.classList.remove('lacze'); $('[data-d=linia]').setAttribute('aria-pressed', 'false');
    $('#d-pokaz').hidden = wl; $('#d-edycja').hidden = !wl; wyslij.hidden = !wl;
    if (wl) { if (!obcy) d = szkic.wez() || d; wzor = nasz; cofnij = []; rysuj(); formularz(); $('[data-d=cofnij]').disabled = $('[data-d=usun]').disabled = true; }
    else { policzTrase(); rysuj(); opisz(null); nawigacja(); }
  }
  function nawigacja() { const inny = JSON.stringify(poprawny(d)) !== JSON.stringify(poprawny(nasz)); $('#d-nasz').hidden = !inny; ramka.classList.toggle('nasz', !inny); $('#d-wstecz').disabled = true; $('#d-dalej').disabled = false; if (!inny) wzor = null; }

  /* --- mysz, palec i klawiatura --- */
  let ciag = null;
  plansza.addEventListener('pointerdown', (e) => {
    const b = e.target.closest('.krok'); if (!edycja || !b || lacze !== null || e.button) return;
    const k = krok(b.dataset.id), skala = plansza.getBoundingClientRect().width / plansza.offsetWidth || 1;
    ciag = { k, skala, x: e.clientX, y: e.clientY, kx: k.x, ky: k.y, ruszyl: false, przed: JSON.stringify(d) };
    plansza.setPointerCapture(e.pointerId);
  });
  plansza.addEventListener('pointermove', (e) => {
    if (!ciag) return;
    const dx = (e.clientX - ciag.x) / ciag.skala, dy = (e.clientY - ciag.y) / ciag.skala;
    if (!ciag.ruszyl && Math.hypot(dx, dy) < 6) return;
    ciag.ruszyl = true;
    ciag.k.x = Math.max(0, Math.min(5600, Math.round((ciag.kx + dx) / SIATKA) * SIATKA)); ciag.k.y = Math.max(0, Math.min(5600, Math.round((ciag.ky + dy) / SIATKA) * SIATKA));
    const b = elementy.get(ciag.k.id); b.style.left = ciag.k.x + 'px'; b.style.top = ciag.k.y + 'px'; rysujLinie();
  });
  let poCiagnieciu = false;
  const pusc = (e) => {
    if (!ciag) return; const c = ciag; ciag = null; poCiagnieciu = true; setTimeout(() => { poCiagnieciu = false; }, 0);
    if (c.ruszyl) { cofnij.push(c.przed); wybierz(c.k); zmienione(); } else if (e.type === 'pointerup') klikKroku(c.k);
    elementy.get(c.k.id).focus({ preventScroll: true });
  };
  plansza.addEventListener('pointerup', pusc); plansza.addEventListener('pointercancel', pusc);
  plansza.addEventListener('click', (e) => { const b = e.target.closest('.krok'); if (b && !poCiagnieciu) klikKroku(krok(b.dataset.id)); });
  plansza.addEventListener('keydown', (e) => {
    const b = e.target.closest('.krok'); if (!edycja || !b) return;
    const s = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key], k = krok(b.dataset.id);
    if (s) { e.preventDefault(); zapamietaj(); k.x = Math.max(0, k.x + s[0] * SIATKA * 2); k.y = Math.max(0, k.y + s[1] * SIATKA * 2); wyb = k; zmienione(); formularz(); } else if (e.key === 'Delete') { wyb = k; usun(); }
  });
  ramka.addEventListener('keydown', (e) => {
    if (!edycja) return;
    if (e.key === 'Escape' && lacze !== null) wybierz(null);
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z' && !/INPUT|TEXTAREA/.test(e.target.tagName)) { e.preventDefault(); AKCJE.cofnij(); }
  });

  /* --- przyciski --- */
  $('#d-graj').addEventListener('click', graj);
  $('#d-wstecz').addEventListener('click', () => { zatrzymaj(); stan(Math.max(0, gdzie - 2)); });
  $('#d-dalej').addEventListener('click', () => { zatrzymaj(); stan(gdzie < 0 ? 0 : Math.min(trasa.length - 1, gdzie + 2)); });
  $('#d-popraw').addEventListener('click', () => tryb(true));
  $('#d-nasz').addEventListener('click', () => { d = kopia(nasz); wzor = null; obcy = false; $('#d-wstep').textContent = wstep; if (location.hash.startsWith('#diagram=')) history.replaceState(null, '', location.pathname + '#logika'); tryb(false); });
  $('#d-edycja').addEventListener('click', (e) => { const b = e.target.closest('[data-d]'); if (b) AKCJE[b.dataset.d](); });
  $('#d-plik').addEventListener('click', () => {
    const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(d, null, 1) + '\n'], { type: 'application/json' })); a.download = 'gniazdo_diagram.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
  wyslij.addEventListener('submit', async (e) => {
    e.preventDefault(); const st = $('.stan', wyslij);
    if (JSON.stringify(poprawny(d)) === JSON.stringify(poprawny(nasz))) { st.textContent = 'Diagram jest taki sam jak nasz. Najpierw coś w nim zmień.'; st.className = 'stan zle'; return; }
    if (await window.gniazdoWyslij('/api/gniazdo/poprawka', { diagram: d, komentarz: $('#d-kom').value, www: wyslij.www.value }, st, $('.btn', wyslij))) {
      $('#d-kom').value = ''; szkic.usun(); st.textContent = 'Poprawka wysłana. Dziękuję, przejrzę ją.'; st.className = 'stan ok';
    }
  });

  function wczytaj() {
    const z = zHasha(); obcy = !!z;
    if (z) { d = z; wzor = nasz; $('#d-wstep').textContent = 'To propozycja poprawki. Zmienione i nowe kroki mają złotą ramkę.'; }
    tryb(false); if (obcy) { wzor = nasz; rysuj(); $('#logika').scrollIntoView(); }
  }
  addEventListener('hashchange', () => { if (location.hash.startsWith('#diagram=')) wczytaj(); });
  wczytaj(); if (document.fonts) document.fonts.ready.then(rysuj);
})();
