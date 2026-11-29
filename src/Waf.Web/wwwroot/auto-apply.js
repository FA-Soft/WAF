// Filter forms that apply themselves (form[data-auto-apply]): a choice in a list, a check box or a date applies at
// once; a text or number field when Enter is pressed or the field is left, so a typed filter is never lost. The
// Apply button stays for use without scripts.
//
// Links with data-keep-filters (the period tabs) take the filter form's current values along, also a value typed but
// not applied yet: the link decides the period, the form everything else.
//
// Listeners on the document, so they keep working after Blazor's enhanced navigation replaces the page content.
(() => {
    'use strict';

    const applying = new Set(['select-one', 'select-multiple', 'checkbox', 'radio', 'date', 'datetime-local', 'text', 'search', 'number']);

    // Pressing such a link moves the focus out of a text field, which fires "change" before the click: that field is
    // then taken along by the link instead of applied on its own (two navigations would race).
    let linkPressed = false;
    document.addEventListener('pointerdown', (event) => {
        linkPressed = event.target instanceof Element && !!event.target.closest('a[data-keep-filters]');
    }, true);
    document.addEventListener('keydown', () => { linkPressed = false; }, true);

    document.addEventListener('change', (event) => {
        const field = event.target;
        const form = field && field.form;
        if (!form || !form.matches('form[data-auto-apply]') || !applying.has(field.type) || linkPressed) {
            return;
        }

        if (typeof form.requestSubmit === 'function') {
            form.requestSubmit(); // runs the form's validation (e.g. a status outside 100-599) like the Apply button
        } else {
            form.submit();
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
})();
