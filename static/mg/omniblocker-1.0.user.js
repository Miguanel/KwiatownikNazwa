// ==UserScript==
// @name         OmniBlocker
// @version      1.0
// @description  Dodaje przycisk zamykania do reklam na stronach i powiększa ich własne krzyżyki.
// @match        *://*/*
// @run-at       document-idle
// @grant        none
// ==/UserScript==

(() => {
    const ADS = [
        'ins.adsbygoogle', '.adsbygoogle', '.ad-container', '.ad-banner', '.advertisement', '.ad-wrapper', '.ad_wrapper',
        '[id^="div-gpt-ad"]', '[id^="dfp-slot-"]', '[id^="google_ads_iframe"]',
        'iframe[src*="googlesyndication"]', 'iframe[src*="doubleclick"]', 'iframe[src*="adservice"]'
    ].join(', ');
    const AD_NAME = /(^|[\s_-])(ads?|advert\w*|reklam\w*|sponsor\w*|banner|promo)([\s_-]|$)/i;
    const NATIVE_X = '[aria-label*="close" i], [aria-label*="zamknij" i], [aria-label*="dismiss" i], [title*="close" i], ' +
        '[title*="zamknij" i], [class*="close" i], [id*="close" i], [class*="dismiss" i]';
    const X_TEXT = /^(×|✕|✖|✗|x|zamknij|close)$/i;
    const CLICKABLE = 'button, a, [role="button"], [onclick]';

    const adBoxOf = el => {
        for (let a = el, i = 0; a && a !== document.body && i < 12; a = a.parentElement, i++) {
            if (a.matches(ADS) || AD_NAME.test(`${a.getAttribute('class') || ''} ${a.id}`)) return a;
            const pos = getComputedStyle(a).position;
            if ((pos === 'fixed' || pos === 'sticky') && a.querySelector('iframe')) return a;
        }
        return null;
    };

    const boostNativeX = el => {
        if (el.dataset.omniNative || el.closest('[data-omni-x]')) return;
        const cs = getComputedStyle(el);
        if (cs.display === 'none' || el.offsetWidth > 200 || el.offsetHeight > 100) return;
        const box = adBoxOf(el);
        if (!box) return;

        el.dataset.omniNative = '1';
        box.dataset.omniHasX = '1';
        const set = (k, v, t = el) => t.style.setProperty(k, v, 'important');
        set('opacity', '1'); set('visibility', 'visible'); set('pointer-events', 'auto'); set('cursor', 'pointer');
        set('min-width', '28px'); set('min-height', '28px'); set('z-index', '2147483647');
        set('outline', '3px solid #ffd400'); set('outline-offset', '1px');
        set('background-color', 'rgba(0,0,0,.75)'); set('color', '#fff'); set('font-size', '18px'); set('line-height', '1');
        el.querySelectorAll('svg, img').forEach(icon => { set('min-width', '16px', icon); set('min-height', '16px', icon); });
        if (cs.display === 'inline' || cs.display === 'block') {
            set('display', cs.display === 'inline' ? 'inline-flex' : 'flex'); set('align-items', 'center'); set('justify-content', 'center');
        }
        if (cs.position === 'static') set('position', 'relative');

        for (let a = el.parentElement; a && a !== box.parentElement; a = a.parentElement) {
            const acs = getComputedStyle(a);
            if (parseFloat(acs.opacity) < 1) set('opacity', '1', a);
            if (acs.visibility === 'hidden') set('visibility', 'visible', a);
        }

        const r = el.getBoundingClientRect();
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        if (hit && !el.contains(hit) && !hit.contains(el) && box.contains(hit)) set('pointer-events', 'none', hit);
    };

    const addOwnX = ad => {
        let box = ad;
        if (ad.tagName === 'IFRAME') {
            box = ad.parentElement;
            if (!box || box.offsetWidth > ad.offsetWidth + 20 || box.offsetHeight > ad.offsetHeight + 20) return;
        }
        if (box === document.body || box.closest('[data-omni-ad]') || box.querySelector('[data-omni-native]')) return;
        if (box.offsetWidth < 30 || box.offsetHeight < 20) return;

        box.dataset.omniAd = '1';
        if (getComputedStyle(box).position === 'static') box.style.position = 'relative';

        const x = document.createElement('button');
        x.dataset.omniX = '1';
        x.textContent = '✕';
        x.title = 'Zamknij reklamę';
        x.style.cssText = 'all:initial;display:block;position:absolute;top:4px;right:4px;z-index:2147483647;' +
            'width:24px;height:24px;border-radius:50%;background:rgba(0,0,0,.75);color:#fff;' +
            'font:bold 14px/24px sans-serif;text-align:center;cursor:pointer;box-shadow:0 0 0 2px #fff;';
        x.addEventListener('click', e => {
            e.preventDefault();
            e.stopPropagation();
            box.style.setProperty('display', 'none', 'important');
        }, true);
        box.appendChild(x);
    };

    setInterval(() => {
        document.querySelectorAll(NATIVE_X).forEach(el => boostNativeX(el.closest(CLICKABLE) || el));
        document.querySelectorAll('body *').forEach(el => {
            if (!el.childElementCount && X_TEXT.test((el.textContent || '').trim())) boostNativeX(el.closest(CLICKABLE) || el);
        });
        document.querySelectorAll(ADS).forEach(addOwnX);
    }, 1000);
})();
