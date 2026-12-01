// Feedback while a form is sent. The button that sent it shows that it is busy (a spinner, aria-busy="true"), and the
// form takes no second click or Enter until the answer has come: Blazor's enhanced page update, or a new page. So a
// slow answer is not sent twice.
//
// The button itself is not disabled: a disabled button is left out of the posted form, and some buttons carry the
// choice (name and value), such as the theme and language menus. A second submit is stopped instead.
//
// Listeners on the document, so they keep working after Blazor's enhanced navigation. Forms that apply themselves
// (data-auto-apply) and forms marked data-no-busy are left alone.
(() => {
    'use strict';

    // A download (the page stays as it is) has no page update to wait for: usable again after a moment.
    const downloadMs = 2500;
    // Should an answer never come (the connection dropped), the form becomes usable again after this.
    const fallbackMs = 30000;

    const pending = new Map(); // form -> { button, timer }

    const release = (form) => {
        const entry = pending.get(form);
        if (!entry) {
            return;
        }
        window.clearTimeout(entry.timer);
        pending.delete(form);
        form.removeAttribute('aria-busy');
        if (entry.button) {
            entry.button.classList.remove('is-busy');
            entry.button.removeAttribute('aria-busy');
        }
    };

    const releaseAll = () => [...pending.keys()].forEach(release);

    const isDownload = (form) => /(^|\/)export\//.test(form.getAttribute('action') || '');

    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || form.matches('[data-auto-apply], [data-no-busy]')) {
            return;
        }

        if (pending.has(form)) {
            // Already on its way: a second click or Enter sends nothing.
            event.preventDefault();
            event.stopImmediatePropagation();
            return;
        }

        const button = event.submitter instanceof HTMLElement ? event.submitter : form.querySelector('button[type="submit"], button:not([type])');
        if (button) {
            button.classList.add('is-busy');
            button.setAttribute('aria-busy', 'true');
        }
        form.setAttribute('aria-busy', 'true');
        pending.set(form, { button, timer: window.setTimeout(() => release(form), isDownload(form) ? downloadMs : fallbackMs) });
    }, true); // before Blazor's own listener, so a second submit never reaches it

    // The answer is there: the page was updated (Blazor keeps unchanged elements, so their marks are taken off here),
    // or it came back from the browser's cache.
    if (window.Blazor && typeof window.Blazor.addEventListener === 'function') {
        window.Blazor.addEventListener('enhancedload', releaseAll);
    }
    window.addEventListener('pageshow', releaseAll);
})();
