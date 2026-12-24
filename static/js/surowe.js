// Surowe cytaty czekające na tłumaczenie: przycisk „Przetłumacz” otwiera formularz pod cytatem.
// Drugi przycisk tłumaczy cytat w przeglądarce czytelnika (wbudowany Translator, Chrome/Edge na komputerze): cytat nie
// opuszcza urządzenia, a czytelnik poprawia wynik i wysyła. Gdy stronę przetłumaczyła wtyczka lub przeglądarka, bierzemy ten tekst.
// Propozycja idzie do backendu, a stamtąd do Siedziby. Na stronie pojawi się dopiero po przyjęciu przez opiekuna.
document.addEventListener('DOMContentLoaded', function () {       // kw_stats.js wczytuje się później niż ten plik
    'use strict';
    const KEY = 'kwTlumaczenia';
    const backend = window.KwStats && window.KwStats.backend;
    const items = document.querySelectorAll('.raw-item[data-nr]');
    if (!backend || !items.length) return;

    function sent() { try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch (e) { return []; } }
    function done(li) {
        const p = document.createElement('p');
        p.className = 'raw-ok';
        p.setAttribute('role', 'status');
        p.textContent = 'Dziękujemy za tłumaczenie. Pojawi się tu, gdy opiekun Kwiatownika je sprawdzi.';
        li.querySelector('.raw-action').replaceChildren(p);
    }
    function oryginal(li) { return li.dataset.oryginal; }
    function naStronie(li) {                                             // tekst podmieniony przez tłumacza przeglądarki
        if (!/^pl\b/i.test(document.documentElement.lang || 'pl')) return '';      // strona przetłumaczona na inny język niż polski
        const t = li.querySelector('blockquote').textContent.replace(/\s+/g, ' ').trim();
        return t.replace(oryginal(li), '').trim();                       // część wtyczek dopisuje tłumaczenie za oryginałem
    }
    function jezyk(li) { return li.querySelector('blockquote').getAttribute('lang'); }
    async function dostepny(para) {
        try { return 'Translator' in self && await Translator.availability(para) !== 'unavailable'; } catch (e) { return false; }
    }
    async function automat(li, form, stan) {
        const gotowe = naStronie(li), para = { sourceLanguage: jezyk(li), targetLanguage: 'pl' };
        let t = gotowe;
        if (!t) {
            stan.textContent = 'Tłumaczę na tym urządzeniu…';
            const tr = await Translator.create({ ...para, monitor(m) {
                m.addEventListener('downloadprogress', e => { stan.textContent = 'Pobieram słownik: ' + Math.round(e.loaded * 100) + '%'; });
            } });
            try { t = (await tr.translate(oryginal(li))).trim(); } finally { if (tr.destroy) tr.destroy(); }
        }
        if (!form.isConnected) return;
        form.tekst.value = t.slice(0, 700);
        form.dataset.automat = form.tekst.value;
        stan.textContent = 'Tłumaczenie automatyczne. Popraw błędy, jeśli je widzisz, i wyślij.';
    }
    function open(li, back, auto) {
        const id = 'raw' + li.dataset.nr, box = li.querySelector('.raw-action');
        box.innerHTML = `<form class="raw-form">
            <label for="${id}">Twoje tłumaczenie na polski</label>
            <textarea id="${id}" name="tekst" rows="3" minlength="12" maxlength="700" required></textarea>
            <input type="text" name="www" tabindex="-1" autocomplete="off" aria-hidden="true" class="raw-www">
            <p class="raw-stan" role="status"></p>
            <p class="raw-info">Przetłumacz wiernie, bez dopisywania. Zachowaj liczby. Nie wpisuj danych osobowych.</p>
            <button type="submit" class="raw-btn">Wyślij tłumaczenie</button>
            <button type="button" class="raw-btn raw-cancel">Anuluj</button>
            <a class="raw-google" target="_blank" rel="noopener nofollow">Otwórz cytat w Tłumaczu Google</a>
            <p class="raw-error" role="alert" hidden></p></form>`;
        const form = box.querySelector('form'), send = form.querySelector('[type=submit]'), err = form.querySelector('.raw-error');
        const stan = form.querySelector('.raw-stan');
        form.querySelector('.raw-google').href = 'https://translate.google.com/?' + new URLSearchParams({ sl: jezyk(li) === 'zh' ? 'zh-CN' : jezyk(li), tl: 'pl', text: oryginal(li) });
        form.tekst.focus();
        form.querySelector('.raw-cancel').addEventListener('click', () => { box.replaceChildren(...back); back[0].focus(); });
        if (auto) automat(li, form, stan).catch(() => { stan.textContent = 'To urządzenie nie przetłumaczyło cytatu. Wpisz tłumaczenie ręcznie albo użyj Tłumacza Google.'; });
        form.addEventListener('submit', async ev => {
            ev.preventDefault();
            send.disabled = true;
            err.hidden = true;
            let msg = 'Nie udało się wysłać. Tekst został w formularzu, spróbuj ponownie za chwilę.';
            try {
                const r = await fetch(backend + '/api/tlumaczenia/propozycja', {      // text/plain = bez zapytania wstępnego CORS
                    method: 'POST', headers: { 'Content-Type': 'text/plain' },
                    body: JSON.stringify({ nr: Number(li.dataset.nr), odcisk: li.dataset.odcisk, tekst: form.tekst.value.trim(),
                                           sposob: form.dataset.automat && form.tekst.value === form.dataset.automat ? 'automat' : 'reczne', www: form.www.value })
                });
                if (r.ok) {
                    try { localStorage.setItem(KEY, JSON.stringify(sent().concat([li.dataset.odcisk]).slice(-500))); } catch (e) { /* tryb prywatny */ }
                    done(li);
                    return;
                }
                if (r.status === 429) msg = 'Dzisiaj nie przyjmiemy już więcej tłumaczeń z tego urządzenia. Spróbuj jutro.';
                if (r.status === 400) msg = 'Tłumaczenie jest za krótkie.';
            } catch (e) { /* brak sieci */ }
            err.textContent = msg;
            err.hidden = false;
            send.disabled = false;
        });
    }
    function przycisk(t) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'raw-btn';
        b.textContent = t;
        return b;
    }
    const was = sent(), pary = {};
    items.forEach(li => {
        li.dataset.oryginal = li.querySelector('blockquote').textContent.replace(/\s+/g, ' ').trim();
        const box = document.createElement('div');
        box.className = 'raw-action';
        li.appendChild(box);
        if (was.includes(li.dataset.odcisk)) { done(li); return; }
        const back = [przycisk('Przetłumacz')];
        back[0].addEventListener('click', () => open(li, back, !!naStronie(li)));
        box.append(...back);
        const drugi = () => {
            if (back.length > 1) return;
            const b = przycisk('Przetłumacz na tym urządzeniu');
            b.addEventListener('click', () => open(li, back, true));
            back.push(b);
            if (back[0].parentElement === box) box.append(b);
        };
        const q = li.querySelector('blockquote');
        new MutationObserver(() => { if (naStronie(li)) { drugi(); back[1].textContent = 'Wyślij tłumaczenie z tego urządzenia'; } })
            .observe(q, { childList: true, characterData: true, subtree: true });
        (pary[q.getAttribute('lang')] = pary[q.getAttribute('lang')] || dostepny({ sourceLanguage: q.getAttribute('lang'), targetLanguage: 'pl' }))
            .then(ok => { if (ok) drugi(); });
    });
});
