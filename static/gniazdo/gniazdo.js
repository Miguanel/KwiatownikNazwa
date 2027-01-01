/* Animacje strony /gniazdo/landingpage/. Wszystko na małych płótnach (1 piksel rysunku = 4 px ekranu), 12 klatek/s,
   rysowane tylko to, co widać na ekranie. Obrazki: atlas.png + współrzędne z atlas.json (przychodzą w #dane). */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const D = JSON.parse($('#dane').textContent), P = 4, POJEMNOSC = D.cytaty.length;
  const obraz = new Image();
  const stan = { ptak: 'ptak', gniazdo: 'gniazdo', dodatki: new Set(), ziarna: [], nr: 0, paczki: 0, moc: 50 };
  let ruch = !matchMedia('(prefers-reduced-motion: reduce)').matches;
  let c = null;                                       // płótno, na którym teraz rysujemy

  /* --- klocki --- */
  function rys(n, x, y, lustro) {
    const a = D.atlas[n]; if (!a) return;
    x = Math.round(x); y = Math.round(y);
    if (!lustro) { c.drawImage(obraz, a[0], a[1], a[2], a[3], x, y, a[2], a[3]); return; }
    c.save(); c.translate(x + a[2], y); c.scale(-1, 1); c.drawImage(obraz, a[0], a[1], a[2], a[3], 0, 0, a[2], a[3]); c.restore();
  }
  const kwadrat = (x, y, w, h, k) => { c.fillStyle = k; c.fillRect(Math.round(x), Math.round(y), Math.round(w), Math.round(h)); };
  const KL = [0, 1, 2, 1];
  const ptak = (x, y, t, lustro, siedzi) => rys(stan.ptak + '_' + (siedzi ? 1 : KL[Math.floor(t * 9) % 4]), x, y, lustro);
  const los = (n) => { const s = Math.sin(n * 127.1) * 43758.5453; return s - Math.floor(s); };
  const ogr = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
  const gladko = (v) => { v = ogr(v); return v * v * (3 - 2 * v); };

  const GX = [30, 22, 38, 14, 46, 26, 34, 18, 42, 10];
  function gniazdo(x, y, t) {
    stan.ziarna.forEach((z, i) => rys(z.kielek ? 'ziarno_t' : 'ziarno', x + GX[i % 10], y + (z.kielek ? -1 : 1) - (i > 6 ? 1 : 0)));
    rys(stan.gniazdo + '_' + (Math.floor(t * 1.2) % 2), x, y);
    if (stan.dodatki.has('lampki')) { rys('lampki_' + (Math.floor(t * 2) % 2), x, y + 9); rys('lampki_' + (Math.floor(t * 2) % 2), x + 32, y + 9); }
    if (stan.paczki) [[29, 7], [15, 6], [43, 6]].slice(0, stan.paczki).forEach((k, i) => rys('kwiat_' + i, x + k[0], y + k[1]));
  }
  function dodatki(x, y, w, h, t) {                    // to, co lata wokół gniazda
    if (stan.dodatki.has('snieg')) snieg(w, h, t, 34);
    if (stan.dodatki.has('swietliki')) for (let i = 0; i < 6; i++)
      if (Math.sin(t * 2.4 + i * 2) > -.2) rys('swietlik', x + 32 + Math.sin(t * .5 + i * 1.7) * 40, y - 6 + Math.cos(t * .7 + i * 2.3) * 12);
    if (stan.dodatki.has('motyle')) for (let i = 0; i < 2; i++)
      rys('motyl_' + (Math.floor(t * 6 + i) % 2), x + 26 + Math.sin(t * .6 + i * 3) * 38, y - 12 + Math.sin(t * 1.3 + i) * 7);
  }
  function snieg(w, h, t, ile) {
    for (let i = 0; i < ile; i++) {
      const y = (los(i + 9) * h + t * (5 + los(i) * 7)) % h;
      rys(i % 3 ? 'platek_1' : 'platek_0', (los(i + 3) * w + Math.sin(t * .8 + i) * 4 + w) % w, y);
    }
  }

  /* --- niebo i las w tle (rysowane raz na zmianę rozmiaru) --- */
  const godz = new Date().getHours(), mies = new Date().getMonth();
  const zima = mies === 11 || mies < 2;
  const pora = godz >= 7 && godz < 16 ? 'dzien' : godz >= 5 && godz < 20 && !(zima && godz > 16) ? 'zmierzch' : 'noc';
  const BARWY = {
    dzien: { niebo: ['#5fa3b8', '#79b5c0', '#96c8c8', '#b5dacd', '#d5ead0'], las: ['#8fbfae', '#5f9a83', '#3a7059'] },
    zmierzch: { niebo: ['#33406b', '#5a5583', '#8f6a8c', '#cf8878', '#f0b878'], las: ['#7a5f7c', '#51486a', '#2f3650'] },
    noc: { niebo: ['#10182f', '#16223f', '#1d3050', '#274260', '#365a70'], las: ['#223f55', '#1a3145', '#132536'] }
  }[pora];
  const BAYER = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];
  function tlo(w, h) {
    const p = document.createElement('canvas'); p.width = w; p.height = h; const k = c; c = p.getContext('2d');
    const N = BARWY.niebo, pas = h * .8 / (N.length - 1);
    for (let y = 0; y < h; y++) {
      const v = ogr(y / pas, 0, N.length - 1.001), i = Math.floor(v), f = (v - i) * 16;
      kwadrat(0, y, w, 1, N[i]);
      c.fillStyle = N[i + 1];
      if (f > .5) for (let x = 0; x < w; x++) if (BAYER[y % 4][x % 4] < f - .5) c.fillRect(x, y, 1, 1);
    }
    if (pora === 'noc') for (let i = 0; i < w / 5; i++) kwadrat(los(i) * w, los(i + 50) * h * .6, 1, 1, i % 4 ? '#8fa5c4' : '#fff6c2');
    const sx = Math.round(w * .84), sy = 34, r = 9;
    for (let y = -r; y <= r; y++) for (let x = -r; x <= r; x++) if (x * x + y * y <= r * r + 4)
      if (pora !== 'noc' || (x + 5) * (x + 5) + (y + 3) * (y + 3) > r * r) kwadrat(sx + x, sy + y, 1, 1, pora === 'noc' ? '#f3e9d2' : x + y < -4 ? '#fff6c2' : '#ffd54a');
    BARWY.las.forEach((k, w2) => {                       // trzy pasma świerków
      const baza = h * (.6 + w2 * .12), H = 14 + w2 * 9;
      for (let x = -10, i = 0; x < w + 10; x += 5 + w2 * 3, i++) {
        const wys = Math.round(H * (.6 + los(i + w2 * 77) * .8)), gora = Math.round(baza - wys + Math.sin(x * .03 + w2) * 6);
        for (let y = 0; y < wys; y++) {
          const s = 1 + Math.floor((y % 7) * .5 + y * .22);
          kwadrat(x - s, gora + y, s * 2 + 1, 1, zima && y % 7 < 2 && y < 16 && w2 ? (pora === 'dzien' ? '#eef6ef' : '#8fa5b8') : k);
        }
        kwadrat(x - 7 - w2 * 2, gora + wys, 16 + w2 * 4, h, k);
      }
    });
    c = k; return p;
  }

  /* --- główna scena: korona drzewa z gniazdem --- */
  const korona = $('.korona'), scena = $('#scena');
  let U = null;                                       // układ policzony z miejsc elementów HTML
  function uklad() {
    const r = korona.getBoundingClientRect(), w = Math.ceil(r.width / 8) * 2, h = Math.ceil(r.height / 4);
    const x0 = r.width / 2 - w * 2;
    if (scena.width !== w || scena.height !== h) { scena.width = w; scena.height = h; }
    Object.assign(scena.style, { width: w * P + 'px', height: h * P + 'px', left: x0 + 'px' });
    const m = (el) => { const e = el.getBoundingClientRect(); return { x: Math.round((e.left - r.left - x0) / P), y: Math.round((e.top - r.top) / P), w: Math.round(e.width / P), h: Math.round(e.height / P) }; };
    const n = m($('#miejsce')), s = m($('#szyld')), z = m($('#zwoj')), waski = r.width <= 900;
    const p = document.createElement('canvas'); p.width = w; p.height = h; const k = c; c = p.getContext('2d');
    c.drawImage(tlo(w, h), 0, 0);
    const niebo = p, d = document.createElement('canvas'); d.width = w; d.height = h; c = d.getContext('2d');
    const pw = D.atlas.pien[2], ph = D.atlas.pien[3], px = w / 2 - pw / 2;
    for (let y = h - ph; y > -ph; y -= ph) rys('pien', px, y);
    const gal = (xa, xb, y) => { for (let x = xa; x < xb; x += 48) { c.save(); c.beginPath(); c.rect(xa, 0, xb - xa, h); c.clip(); rys('galaz', x, y); c.restore(); } };
    const lina = (x, a, b) => { for (let y = a; y < b; y++) { kwadrat(x - 1, y, 3, 1, '#2a1410'); kwadrat(x, y, 1, 1, y % 3 ? '#c49a6c' : '#7a4f2c'); } };
    const gy = n.y + n.h - 3;
    lina(z.x + 12, gy + 6, z.y + 2); lina(z.x + z.w - 12, gy + 6, z.y + 2);
    gal(waski ? 0 : w / 2 + 12, w, gy);
    const sg = waski ? 4 : s.y - 18;
    lina(s.x + 10, waski ? 0 : sg + 6, s.y + 1); lina(s.x + s.w - 10, waski ? 0 : sg + 6, s.y + 1);
    if (!waski) gal(0, w / 2 - 12, sg);
    // liście: na końcach gałęzi i u góry
    if (!waski) {
      for (let x = w - 30, i = 0; x > n.x + n.w + 26; x -= 26, i++) rys('kepa_' + (i % 3 + 1), x, gy - 15 + (i % 2) * 8);
      for (let x = -8, i = 0; x < s.x - 24; x += 27, i++) rys('kepa_' + (i % 3 + 1), x, sg - 13 + (i % 2) * 8);
      rys('kepa_3', s.x + s.w / 2, sg - 9);
    } else { rys('kepa_2', -12, gy - 11); rys('kepa_1', w - 26, gy - 13); }
    for (let i = 0, x = -14; x < w; x += 19, i++) rys('kepa_' + (i % 3 + 1), x, -12 + los(i) * 8 + (waski ? -4 : Math.abs(x + 20 - w / 2) < 60 ? 6 : 0));
    c = k; U = { w, h, n, niebo, drzewo: d, waski };
  }

  /* lot: przylot z ziarnem -> siad -> tłumaczenie -> odlot (albo zabranie worka) */
  const lot = { faza: 'czeka', t: 0, strona: 1, cytat: null, nastepny: 2.5, spada: null };
  const F = { przylot: 1.9, siedzi: 2.4, odlot: 1.6 };
  function start(pakuj) {
    if (lot.faza !== 'czeka') return false;
    lot.pakuj = pakuj || stan.ziarna.length >= POJEMNOSC;
    if (lot.pakuj && !stan.ziarna.length) return false;
    if (!lot.pakuj) lot.cytat = D.cytaty[stan.nr++ % D.cytaty.length];
    lot.strona = -lot.strona; lot.faza = 'przylot'; lot.t = 0;
    if (!ruch) { usiadl(); przetlumacz(); if (lot.pakuj) oddaj(); lot.faza = 'czeka'; rysujWszystko(); }
    odswiez(); return true;
  }
  function usiadl() {
    if (lot.pakuj) { lot.worek = true; return; }
    stan.ziarna.push({ q: lot.cytat, kielek: false }); pokaz(lot.cytat, true); odswiez();
  }
  function przetlumacz() {
    if (lot.pakuj) return;
    stan.ziarna[stan.ziarna.length - 1].kielek = true; $('#zwoj').classList.remove('czeka'); odswiez();
  }
  function oddaj() { stan.ziarna = []; stan.paczki = Math.min(3, stan.paczki + 1); lot.worek = false; odswiez(); }
  function krok(dt) {
    if (lot.faza === 'czeka') { lot.nastepny -= dt; if (lot.nastepny <= 0) { lot.nastepny = 9; start(); } return; }
    const bylo = lot.t; lot.t += dt;
    if (lot.faza === 'siedzi' && bylo < 1.2 && lot.t >= 1.2) przetlumacz();
    if (lot.t >= F[lot.faza]) {
      lot.t = 0;
      if (lot.faza === 'przylot') { lot.faza = 'siedzi'; usiadl(); }
      else if (lot.faza === 'siedzi') { lot.faza = 'odlot'; if (lot.pakuj) { lot.niesie = true; oddaj(); } }
      else { lot.faza = 'czeka'; lot.nastepny = 9; lot.niesie = false; odswiez(); }
    }
  }
  function lecacy(nx, ny, w, t) {                     // ten sam lot w obu scenach
    if (lot.faza === 'czeka') return;
    const s = lot.strona, cx = nx + 19, cy = ny - 13, start = s > 0 ? -30 : w + 6, meta = s > 0 ? w + 6 : -30;
    if (lot.faza === 'przylot') {
      const v = gladko(lot.t / F.przylot), x = start + (cx - start) * v, y = cy - 26 * (1 - v) + Math.sin(v * 9) * 3 * (1 - v);
      ptak(x, y, t, s < 0); if (!lot.pakuj) rys('ziarno', s > 0 ? x + 23 : x - 1, y + 9);
    } else if (lot.faza === 'siedzi') {
      ptak(cx, cy + (lot.t < .15 ? 1 : 0), t, s < 0, true);
      if (lot.pakuj) rys('worek', cx + 7, ny + 3 - Math.min(5, lot.t * 4));
      else if (lot.t > 1.1 && lot.t < 1.7) rys(lot.t < 1.4 ? 'iskra_0' : 'iskra_1', nx + GX[(stan.ziarna.length - 1) % 10], ny - 2);
    } else {
      const v = lot.t / F.odlot, q = v * v, x = cx + (meta - cx) * q, y = cy - 30 * v;
      ptak(x, y, t, s < 0); if (lot.niesie) rys('worek', x + 7, y + 13);
    }
  }
  function rysKorona(t) {
    c = scena.getContext('2d'); c.drawImage(U.niebo, 0, 0);
    for (let i = 0; i < 5; i++) if (pora !== 'noc') rys(i % 2 ? 'chmura_1' : 'chmura_2', (los(i) * U.w + t * (1 + i * .4)) % (U.w + 30) - 25, 26 + los(i + 7) * U.h * .28);
    c.drawImage(U.drzewo, 0, 0);
    gniazdo(U.n.x, U.n.y, t); lecacy(U.n.x, U.n.y, U.w, t);
    if (zima && !stan.dodatki.has('snieg')) snieg(U.w, U.h, t, 22);
    if (pora !== 'dzien') for (let i = 0; i < 9; i++) if (Math.sin(t * 2 + i * 2.1) > 0) rys('swietlik', los(i + 4) * U.w + Math.sin(t * .4 + i) * 9, U.h * (.45 + los(i) * .45) + Math.cos(t * .5 + i) * 6);
    dodatki(U.n.x, U.n.y, U.w, U.h, t);
  }

  /* --- nad oknem programu: tyle ptaków, ile robotnic --- */
  const nad = $('#nad-oknem');
  const rdzenie = navigator.hardwareConcurrency || 4;
  const robotnice = () => Math.max(1, Math.round(Math.max(2, Math.min(8, rdzenie)) * stan.moc / 100));   // jak gniazdo/zasoby.py
  function rysOkno(t) {
    const w = Math.round(nad.clientWidth / P), h = 44;
    if (nad.width !== w || nad.height !== h) { nad.width = w; nad.height = h; }
    c = nad.getContext('2d'); c.clearRect(0, 0, w, h);
    const nx = Math.round(w / 2 - 32), ny = h - 15, n = robotnice();
    for (let i = 0; i < n; i++) {
      const f = (t * .11 + i / n) % 1, wPrawo = i % 2 === 0, x = -28 + (w + 34) * (wPrawo ? f : 1 - f), y = 2 + (i % 3) * 5 + Math.sin(f * 14 + i) * 2;
      ptak(x, y, t + i * .3, !wPrawo);
    }
    gniazdo(nx, ny, t); dodatki(nx, ny, w, h, t);
  }

  /* --- małe sceny --- */
  const cykl = (t, d) => (t % d) / d;

  const SCENY = {
    strony(t) {                                       // ptak zagląda do trzech stron, z ostatniej wylatuje ziarno
      kwadrat(0, 0, 96, 60, '#4d8577'); kwadrat(0, 52, 96, 8, '#54361f'); kwadrat(0, 52, 96, 1, '#94643a');
      const f = cykl(t, 9) * 3, i = Math.floor(f), v = f - i, X = [6, 37, 68];
      X.forEach((x, k) => { rys('str_' + (k + 1), x, 24); });
      const w = Math.min(4, Math.floor(ogr((v - .3) / .5) * 5));
      if (v > .3 && v < .9) kwadrat(X[i] + 2, 29 + w * 4, 18, 5, 'rgba(255,213,74,.55)');
      const z = i ? X[i - 1] : -34, x = z + (X[i] - z) * gladko(v / .3) - 2;
      const koniec = i === 2 && v > .85 ? (v - .85) * 260 : 0;
      ptak(x + koniec, 5 - koniec * .3 + (v < .3 ? -Math.sin(v / .3 * 3.14) * 3 : 0), t, false, v > .3 && !koniec);
      if (i === 2 && v > .6) rys('ziarno', x + 23 + koniec, 14 - koniec * .3);
    },
    kielek(t) {                                       // obcy cytat -> ten sam po polsku, z ziarna rośnie kiełek
      kwadrat(0, 0, 96, 60, '#6b5a8a'); kwadrat(0, 46, 96, 14, '#54361f'); kwadrat(0, 46, 96, 1, '#a7774d');
      const v = cykl(t, 7);
      rys('str_1', 7, 16); rys('str_pl', 67, 16);
      const ile = Math.floor(ogr((v - .15) / .45) * 5);
      kwadrat(69, 21 + ile * 4, 18, Math.max(0, 19 - ile * 4), '#f3e9d2');
      if (v < .6) for (let i = 0; i < 3; i++) kwadrat(31 + ((t * 14 + i * 12) % 34), 24 + i * 4, 3, 1, '#ffd54a');
      if (v > .7) rys('kielek_3', 43, 26); else if (v > .5) rys('kielek_2', 45, 31); else if (v > .3) rys('kielek_1', 46, 33);
      rys('ziarno_duze', 42, 34);
      if (v > .7 && v < .8) rys('iskra_1', 52, 22);
    },
    paczka(t) {                                       // noc, ptak niesie worek do chatki
      kwadrat(0, 0, 96, 60, '#1d3050'); for (let i = 0; i < 16; i++) kwadrat(los(i) * 96, los(i + 30) * 26, 1, 1, '#c9d6e6');
      for (let i = 0; i < 14; i++) { const H = 12 + los(i) * 12; for (let y = 0; y < H; y++) kwadrat(i * 8 - y * .3, 50 - H + y, y * .6 + 1, 1, '#1a3145'); }
      kwadrat(0, 50, 96, 10, '#223f36');
      const v = cykl(t, 8); rys('chata', 48, 13);
      for (let i = 0; i < 3; i++) { const f = (t * .3 + i / 3) % 1; rys('dym', 79 + Math.sin(f * 5) * 2, 13 - f * 14); }
      if (v > .55 && v < .95) rys('swiatlo', 59, 40);
      if (v < .5) { const x = -30 + gladko(v * 2) * 74; ptak(x, 14 + Math.sin(v * 20) * 2, t, false); rys('worek', x + 8, 26 + Math.sin(v * 20) * 2); }
      else { rys('worek', 47, 43); if (v < .95) { const q = (v - .5) * 2.2; ptak(44 - q * 90, 14 - q * 14, t, true); } }
    },
    decyzja(t) {                                      // stempel: tak, tak, nie
      kwadrat(0, 0, 96, 60, '#8a4a3c'); kwadrat(0, 44, 96, 16, '#6b4428'); kwadrat(0, 44, 96, 1, '#a7774d');
      const f = cykl(t, 12) * 3, i = Math.floor(f), v = f - i, dobre = i !== 2;
      const x = v < .2 ? -24 + gladko(v / .2) * 60 : v > .75 && dobre ? 36 + (v - .75) * 260 : 36, y = !dobre && v > .75 ? 14 + (v - .75) * 130 : 14;
      rys('kosz', 41, 46); const kw = i === 0 ? (v > .8 ? 1 : 0) : i === 1 ? (v > .8 ? 3 : 2) : 3;
      if (kw) rys('kwiat_' + kw + 'k', 80, 45 - D.atlas['kwiat_' + kw + 'k'][3]);
      kwadrat(76, 45, 14, 10, '#a7774d'); kwadrat(77, 46, 12, 8, '#b3261e');
      if (y < 40) rys('str_pl', x, y);
      if (v > .5 && y < 40) rys(dobre ? 'tak' : 'nie', x + 8, y + 19);
      const sy = v < .35 ? 2 : v < .5 ? 2 + (v - .35) / .15 * 22 : v < .65 ? 24 - (v - .5) / .15 * 22 : 2;
      if (v > .2 && v < .8) rys('stempel', 42, sy);
    },
    sadzonka(t) {
      const v = cykl(t, 10); rys('ziarno_duze', 18, 30); 
      if (v > .75) rys('kwiat_3k', 20, 19); else if (v > .45) rys('kielek_3', 19, 22); else if (v > .3) rys('kielek_2', 21, 27); else if (v > .15) rys('kielek_1', 22, 29);
      if (Math.sin(t * 2) > 0) rys('swietlik', 8 + Math.sin(t) * 3, 14); if (Math.sin(t * 2 + 2) > 0) rys('swietlik', 38, 10 + Math.cos(t) * 3);
    }
  };

  /* --- pętla: tylko widoczne płótna --- */
  const widoczne = new Set(), zegar = { t: 0, ost: 0 };
  const RYS = new Map([[scena, rysKorona], [nad, rysOkno]]);
  $$('[data-scena]').forEach((p) => RYS.set(p, (t) => { c = p.getContext('2d'); c.clearRect(0, 0, p.width, p.height); SCENY[p.dataset.scena](t); }));
  function rysujWszystko() { if (U) widoczne.forEach((p) => RYS.get(p)(ruch ? zegar.t : 5.9)); }
  function petla(teraz) {
    requestAnimationFrame(petla);
    if (teraz - zegar.ost < 82) return;
    const dt = Math.min(.2, (teraz - zegar.ost) / 1000); zegar.ost = teraz;
    if (!ruch || !widoczne.size) return;
    zegar.t += dt;
    if (widoczne.has(scena) || widoczne.has(nad) || lot.faza !== 'czeka') krok(dt);
    rysujWszystko();
  }

  /* --- papirus i okno programu --- */
  function pokaz(q, czeka) {
    $('#zwoj').classList.toggle('czeka', czeka);
    $('#z-roslina').textContent = q.roslina; $('#z-jezyk').textContent = q.jezyk;
    const b = $('#z-cytat'); b.textContent = q.cytat; b.lang = q.kod;
    $('#z-tekst').textContent = q.tekst;
    const a = $('#z-url'); a.href = q.url; a.textContent = q.strona;
    $('#z-karta').href = D.karta.replace(D.cytaty[0].id, q.id);
  }
  function odswiez() {
    $('#licznik').textContent = `Ziarna ${stan.ziarna.length}/${POJEMNOSC}`;
    const zajety = lot.faza !== 'czeka';
    $$('[data-lec]').forEach((b) => { b.setAttribute('aria-disabled', zajety); });
    $('#spakuj').disabled = zajety || !stan.ziarna.length;
    $('#pusto').hidden = !!stan.ziarna.length;
    const l = $('#lista');
    if (l.children.length > stan.ziarna.length) l.textContent = '';
    stan.ziarna.slice(l.children.length).forEach(({ q }) => {
      const li = document.createElement('li'), b = document.createElement('b'), a = document.createElement('a');
      b.textContent = q.roslina; a.href = q.url; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = q.strona;
      li.append(b, ' ', q.tekst, ' ', a); l.append(li);
    });
  }
  $$('[data-lec]').forEach((b) => b.addEventListener('click', () => {
    if (!start()) return;
    $('#glos').textContent = lot.pakuj ? 'Gniazdo jest pełne. Ptak zabiera worek do Siedziby.' : `Ptak przynosi ziarno: ${lot.cytat.roslina}. ${lot.cytat.tekst}`;
  }));
  $('#spakuj').addEventListener('click', () => { if (start(true)) $('#glos').textContent = 'Ptak zabiera worek do Siedziby.'; });
  const suwak = $('#moc');
  function moc() {
    stan.moc = +suwak.value; const n = robotnice();
    $('#moc-ile').textContent = stan.moc + '%';
    $('#moc-opis').textContent = `Na tym komputerze: ${n} ${n === 1 ? 'robotnica' : n < 5 ? 'robotnice' : 'robotnic'} naraz. Tyle ptaków lata nad oknem.`;
    if (!ruch) rysujWszystko();
  }
  suwak.addEventListener('input', moc);
  $$('.towar input').forEach((i) => i.addEventListener('change', () => {
    if (i.type === 'radio') stan[i.name] = i.value; else stan.dodatki[i.checked ? 'add' : 'delete'](i.value);
    if (!ruch) rysujWszystko();
  }));
  const zak = $$('[role=tab]');
  function wybierz(z, fokus) {
    zak.forEach((x) => { const on = x === z; x.setAttribute('aria-selected', on); x.tabIndex = on ? 0 : -1; $('#' + x.getAttribute('aria-controls')).hidden = !on; });
    if (fokus) z.focus();
  }
  zak.forEach((z, i) => {
    z.addEventListener('click', () => wybierz(z));
    z.addEventListener('keydown', (e) => {
      const k = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: zak.length - 1 }[e.key];
      if (k !== undefined) { e.preventDefault(); wybierz(zak[(k + zak.length) % zak.length], true); }
    });
  });
  const pauza = $('#pauza');
  function opisPauzy() { pauza.textContent = ruch ? 'Zatrzymaj ruch' : 'Włącz ruch'; pauza.setAttribute('aria-pressed', !ruch); }
  pauza.addEventListener('click', () => {
    ruch = !ruch;
    if (!ruch && lot.faza !== 'czeka') {                 // dokończ rozpoczęty lot od razu
      if (lot.faza === 'przylot') usiadl();
      if (lot.faza !== 'odlot') { przetlumacz(); if (lot.pakuj) oddaj(); }
      lot.faza = 'czeka'; lot.niesie = false; lot.nastepny = 9; odswiez();
    }
    opisPauzy(); rysujWszystko();
  });

  /* --- film i powiększanie zrzutów --- */
  const film = $('#film');
  let filmWidac = false;
  const filmuj = () => { if (ruch && filmWidac) film.play().catch(() => {}); else film.pause(); };
  new IntersectionObserver((w) => { filmWidac = w[w.length - 1].isIntersecting; filmuj(); }, { threshold: .25 }).observe(film);
  pauza.addEventListener('click', filmuj);
  const duzy = $('#duzy'), duzyObraz = $('img', duzy);
  document.addEventListener('click', (e) => {
    const z = e.target.closest('.zrzut');
    if (z) {
      const i = $('img', z); duzyObraz.src = i.currentSrc || i.src; duzyObraz.alt = i.alt;
      duzyObraz.width = i.getAttribute('width'); duzyObraz.height = i.getAttribute('height'); duzy.showModal();
    } else if (duzy.open && (e.target === duzy || e.target.closest('#duzy .btn'))) duzy.close();
  });

  /* --- wysyłka na serwer (diagram.js też z niej korzysta) --- */
  const CZEMU = { 400: 'Serwer nie przyjął danych. Sprawdź pola i spróbuj jeszcze raz.', 413: 'Tego jest za dużo. Skróć tekst.', 429: 'To już wszystko na dziś. Wróć jutro.' };
  window.gniazdoWyslij = async (sciezka, dane, stanEl, guzik) => {
    const pisz = (t, k) => { stanEl.textContent = t; stanEl.className = 'stan ' + (k || ''); };
    guzik.disabled = true; pisz('Wysyłam…');
    const budzi = setTimeout(() => pisz('Serwer się budzi. To może potrwać około minuty.'), 5000);
    const stop = new AbortController(), koniec = setTimeout(() => stop.abort(), 90000);
    let kod = 0;
    try { kod = (await fetch(D.api + sciezka, { method: 'POST', body: JSON.stringify(dane), signal: stop.signal })).status; } catch (e) { /* brak sieci */ }
    clearTimeout(budzi); clearTimeout(koniec); guzik.disabled = false;
    if (kod === 204) { pisz(''); return true; }
    pisz(CZEMU[kod] || 'Nie udało się wysłać. Twój tekst został w formularzu, spróbuj za kilka minut.', 'zle');
    return false;
  };
  const pola = (f) => Object.fromEntries(new FormData(f));
  const bf = $('#b-form'), wf = $('#b-wypisz');
  bf.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = $('.stan', bf);
    if (await gniazdoWyslij('/api/gniazdo/beta', { ...pola(bf), zgoda: bf.zgoda.checked }, st, $('.btn', bf))) {
      bf.reset(); st.textContent = 'Jesteś na liście. Napiszę, gdy prototyp będzie gotowy.'; st.className = 'stan ok';
    }
  });
  wf.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = $('.stan', wf);
    if (await gniazdoWyslij('/api/gniazdo/beta/wypisz', pola(wf), st, $('.btn', wf))) { wf.reset(); st.textContent = 'Gotowe. Tego adresu nie ma na liście.'; st.className = 'stan ok'; }
  });
  // darmowy serwer zasypia: budzimy go, gdy ktoś dochodzi do formularza
  const budzik = new IntersectionObserver((w) => { if (w.some((x) => x.isIntersecting)) { budzik.disconnect(); if (D.api) fetch(D.api + '/api/ping', { mode: 'no-cors' }).catch(() => {}); } }, { rootMargin: '600px' });
  budzik.observe($('#beta')); budzik.observe($('#d-wyslij').parentElement);

  obraz.onload = () => {
    uklad(); moc(); odswiez(); opisPauzy();
    new ResizeObserver(() => { uklad(); if (!ruch) rysujWszystko(); }).observe(korona);
    const io = new IntersectionObserver((w) => { w.forEach((x) => widoczne[x.isIntersecting ? 'add' : 'delete'](x.target)); if (!ruch) rysujWszystko(); }, { rootMargin: '60px' });
    RYS.forEach((_, p) => io.observe(p));
    if (document.fonts) document.fonts.ready.then(uklad);
    requestAnimationFrame(petla);
  };
  obraz.src = D.obraz;
})();
