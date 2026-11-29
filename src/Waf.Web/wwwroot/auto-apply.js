// Filter forms that apply themselves (form[data-auto-apply]), without an Apply button (the stylesheet hides it when
// scripts run; it stays for use without scripts):
//   - a choice in a list or a check box applies at once;
//   - a text, number or date field applies when typing pauses (or on Enter, or when the field is left), and the cursor
//     is put back in the field after the page has loaded again, so typing can simply go on.
//
// Links with data-keep-filters (the period tabs, the source levels) take the filter form's current values along, also
// a value typed but not applied yet: the link decides its own parameters, the form everything else.
//
// Listeners on the document, so they keep working after Blazor's enhanced navigation replaces the page content.
(() => {
    'use strict';

    const atOnce = new Set(['select-one', 'select-multiple', 'checkbox', 'radio']);
    const whenTypingPauses = new Set(['text', 'search', 'number', 'date', 'datetime-local']);
    const pause = 800; // ms without typing before a text field applies
    const focusKey = 'waf-auto-apply-focus';

    const autoForm = (field) => {
        const form = field && field.form;
        return form && form.matches('form[data-auto-apply]') ? form : null;
    };

    // Pressing a data-keep-filters link moves the focus out of a text field, which fires "change" before the click:
    // that field is then taken along by the link instead of applied on its own (two navigations would race).
    let linkPressed = false;
    let timer = 0;

    const apply = (form, field) => {
        window.clearTimeout(timer);
        if (!form.checkValidity()) {
            return; // e.g. a status outside 100-599 or half a date: wait for a valid value
        }
        if (field && whenTypingPauses.has(field.type) && field.id) {
            try {
                window.sessionStorage.setItem(focusKey, JSON.stringify({
                    path: window.location.pathname,
                    id: field.id,
                    start: field.selectionStart,
                    end: field.selectionEnd,
                }));
            } catch {
                // Storage blocked: the cursor is not put back, nothing else changes.
            }
        }
        if (typeof form.requestSubmit === 'function') {
            form.requestSubmit(); // runs the form's own submit handling (the custom period converts its times)
        } else {
            form.submit();
        }
    };

    document.addEventListener('pointerdown', (event) => {
        linkPressed = event.target instanceof Element && !!event.target.closest('a[data-keep-filters]');
    }, true);
    document.addEventListener('keydown', () => { linkPressed = false; }, true);

    document.addEventListener('input', (event) => {
        const field = event.target;
        const form = autoForm(field);
        if (!form || !whenTypingPauses.has(field.type)) {
            return;
        }
        window.clearTimeout(timer);
        timer = window.setTimeout(() => {
            if (field.value !== field.defaultValue) {
                apply(form, field);
            }
        }, pause);
    });

    document.addEventListener('change', (event) => {
        const field = event.target;
        const form = autoForm(field);
        if (!form || linkPressed || !(atOnce.has(field.type) || whenTypingPauses.has(field.type))) {
            return;
        }
        if (atOnce.has(field.type)) {
            apply(form, field);
        } else if (field.value !== field.defaultValue && document.activeElement !== field) {
            apply(form, field); // a text field left with a new value; while it has the focus the pause decides
        }
    });

    document.addEventListener('keydown', (event) => {
        const field = event.target;
        const form = event.key === 'Enter' && field instanceof HTMLInputElement ? autoForm(field) : null;
        if (form && whenTypingPauses.has(field.type)) {
            event.preventDefault();
            apply(form, field);
        }
    });

    // Capture phase: before Blazor's own link handling, which then leaves the prevented click alone.
    document.addEventListener('click', (event) => {
        linkPressed = false;
        const link = event.target instanceof Element ? event.target.closest('a[data-keep-filters]') : null;
        const form = document.querySelector('form[data-auto-apply]');
        if (!link || !form || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
            return; // a new tab or window keeps the link as it is
        }
        window.clearTimeout(timer);

        // The link's own parameters (the period, and filters the form does not show), with every field of the form
        // replaced by what the form holds now.
        const target = new URL(link.href, document.baseURI);
        const fields = new Set([...form.elements].map((element) => element.name).filter((name) => name && !['period', 'from', 'to'].includes(name)));
        fields.forEach((name) => target.searchParams.delete(name));
        new FormData(form).forEach((value, name) => {
            if (fields.has(name) && typeof value === 'string' && value !== '') {
                target.searchParams.append(name, value);
            }
        });

        event.preventDefault();
        if (window.Blazor && typeof window.Blazor.navigateTo === 'function') {
            window.Blazor.navigateTo(target.href);
        } else {
            window.location.href = target.href;
        }
    }, true);

    // After the page has loaded again: the cursor back in the field that was being typed in.
    const restoreFocus = () => {
        let saved = null;
        try {
            saved = JSON.parse(window.sessionStorage.getItem(focusKey) || 'null');
            window.sessionStorage.removeItem(focusKey);
        } catch {
            return;
        }
        const field = saved && saved.path === window.location.pathname ? document.getElementById(saved.id) : null;
        if (!(field instanceof HTMLInputElement)) {
            return;
        }
        const details = field.closest('details');
        if (details) {
            details.open = true;
        }
        field.focus();
        try {
            const end = field.value.length;
            field.setSelectionRange(Math.min(saved.start ?? end, end), Math.min(saved.end ?? end, end));
        } catch {
            // Number and date fields have no text cursor.
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', restoreFocus);
    } else {
        restoreFocus();
    }
    if (window.Blazor && typeof window.Blazor.addEventListener === 'function') {
        window.Blazor.addEventListener('enhancedload', restoreFocus);
    }
})();
