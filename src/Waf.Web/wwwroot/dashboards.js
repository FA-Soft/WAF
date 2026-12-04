// The built-in dashboards of the Performance page (Overview, Attacks, Backends, Gateway health): charts drawn with
// uPlot from data-dashboard (JSON written by the server), and every 15 seconds the same JSON fetched again from
// data-source to update the figures, lists and charts in place. Without JavaScript the figures and lists still show.
// Nothing is built from HTML strings, and all files are same-origin, so the strict Content-Security-Policy applies.
(() => {
    'use strict';

    let root = null;
    let drawnData = null;
    let data = null;
    let charts = new Map(); // chart id -> { element, plot, key }
    let timer = null;
    let resizeObserver = null;
    let failures = 0;

    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const clock = { hourCycle: 'h23' };
    const lang = () => document.documentElement.lang || undefined;
    const text = (name) => (root && root.dataset['text' + name]) || '';
    const css = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
    const number = (value, digits = 1) =>
        value === null || value === undefined ? '–' : new Intl.NumberFormat(lang(), { maximumFractionDigits: digits }).format(value);

    // How a value of a unit is written: on the axis (short) and in the legend.
    const format = (unit, v) => {
        if (v === null || v === undefined || Number.isNaN(v)) {
            return '–';
        }
        switch (unit) {
            case 'rate':
                return `${number(v, Math.abs(v) < 10 ? 2 : 1)}/s`;
            case 'percent':
                return new Intl.NumberFormat(lang(), { style: 'percent', maximumFractionDigits: Math.abs(v) < 0.1 ? 2 : 1 }).format(v);
            case 'bytes':
                return Math.abs(v) >= 1024 ** 3 ? `${number(v / 1024 ** 3, 2)} GB` : `${number(v / 1024 ** 2, Math.abs(v) < 10 * 1024 ** 2 ? 1 : 0)} MB`;
            case 'ms':
                return `${number(v, v < 10 ? 1 : 0)} ms`;
            case 'state':
                return v >= 1 ? text('Healthy') : text('Unhealthy');
            default:
                return number(v, Math.abs(v) < 10 ? 1 : 0);
        }
    };

    // Fixed meanings, then the palette of the pie charts (admin.css) for the other lines.
    const named = { ok: ['--ok', '#1d7a46'], warn: ['--warn', '#8a5a00'], danger: ['--danger', '#b3261e'], accent: ['--accent', '#1f5fbf'], muted: ['--muted', '#5b6574'] };
    const palette = ['#1f5fbf', '#b3261e', '#1d7a46', '#8e44ad', '#b35900', '#0e7c86', '#7a5c00', '#4b5563'];
    const colors = (lines) => {
        let next = 0;
        return lines.map((line) => {
            if (line.color && named[line.color]) {
                return css(...named[line.color]);
            }
            const i = next++ % palette.length;
            return css(`--pie-${i + 1}`, palette[i]);
        });
    };

    // A lighter, opaque version of a colour for the area under a stacked line (layers do not mix).
    const tint = (color, amount) => {
        const parse = (c) => (/^#[0-9a-f]{6}$/i.test(c) ? [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16)) : null);
        const a = parse(color);
        const b = parse(css('--surface', '#ffffff'));
        if (!a || !b) {
            return color;
        }
        return `rgb(${a.map((v, i) => Math.round(v * amount + b[i] * (1 - amount))).join(',')})`;
    };

    const timeLabel = (seconds, span) => {
        const moment = new Date(seconds * 1000);
        if (span > 2 * 86400) {
            return moment.toLocaleDateString(lang(), span > 400 * 86400 ? { year: 'numeric', month: 'short' } : { month: 'short', day: 'numeric' });
        }
        return moment.toLocaleTimeString(lang(), { ...clock, hour: '2-digit', minute: '2-digit' });
    };
    const moment = (seconds) => new Date(seconds * 1000).toLocaleString(lang(), clock);
    const axisFont = '12px system-ui, -apple-system, "Segoe UI", sans-serif';

    const chartHeight = (width) => (width < 600 ? 200 : 240);

    const background = () => ({
        hooks: {
            drawClear: (u) => {
                u.ctx.fillStyle = css('--surface', '#ffffff');
                u.ctx.fillRect(0, 0, u.ctx.canvas.width, u.ctx.canvas.height);
            },
        },
    });

    // The values to draw: for a stacked chart every line on top of the ones after it (the first is the total).
    const plotData = (chart) => {
        const lines = chart.lines.map((l) => l.values);
        if (!chart.stacked) {
            return [data.times, ...lines];
        }
        const stacked = lines.map((values, k) => values.map((v, i) => {
            if (v === null) {
                return null;
            }
            let sum = 0;
            for (let j = k; j < lines.length; j++) {
                sum += lines[j][i] || 0;
            }
            return sum;
        }));
        return [data.times, ...stacked];
    };

    // What decides whether a chart can be updated in place: its lines and unit.
    const keyOf = (chart) => `${chart.unit}|${chart.stacked}|${chart.lines.map((l) => l.label).join('\u0001')}`;

    const createChart = (id, chart, element) => {
        const textColor = css('--text', '#1d2430');
        const border = css('--border', '#d9dee5');
        const axis = { stroke: textColor, grid: { stroke: border, width: 1 }, ticks: { stroke: border, width: 1 }, font: axisFont };
        const lineColors = colors(chart.lines);
        const width = Math.max(260, element.clientWidth);
        const span = (data.times.at(-1) || 0) - (data.times[0] || 0);
        const series = [{ value: (u, v) => (v === null ? '–' : moment(v)) }];
        chart.lines.forEach((line, k) => {
            series.push({
                label: line.label,
                stroke: lineColors[k],
                width: chart.stacked ? 1 : 1.75,
                fill: chart.stacked ? tint(lineColors[k], 0.45) : undefined,
                spanGaps: false,
                // The legend shows the line's own value, not the top of its stack.
                value: (u, v, si, i) => format(chart.unit, i === null || i === undefined ? null : charts.get(id).lines[k].values[i]),
                points: { show: false },
            });
        });
        const y = chart.unit === 'state' ? { range: [0, 1.05] } : { range: (u, min, max) => [Math.min(0, min ?? 0), max > 0 ? max * 1.1 : 1] };
        return new uPlot({
            width,
            height: chartHeight(width),
            series,
            axes: [
                {
                    ...axis,
                    space: 70,
                    values: (u, ticks) => ticks.map((tick) => timeLabel(tick, span)),
                },
                {
                    ...axis,
                    size: 64,
                    values: (u, ticks) => ticks.map((t) => format(chart.unit === 'state' ? 'count' : chart.unit, t)),
                },
            ],
            scales: { x: { time: true }, y },
            legend: { live: true },
            cursor: { drag: { x: false, y: false } },
            plugins: [background()],
        }, plotData(chart), element);
    };

    const drawChart = (id) => {
        const chart = data.charts[id];
        const element = root.querySelector(`[data-chart-id="${CSS.escape(id)}"]`);
        if (!chart || !element || !window.uPlot) {
            return;
        }
        const empty = element.parentElement.querySelector('[data-empty]');
        const hasData = chart.lines.some((l) => l.values.some((v) => v !== null));
        if (empty) {
            empty.hidden = hasData;
        }
        element.hidden = !hasData;

        const drawn = charts.get(id);
        const key = keyOf(chart);
        if (drawn && drawn.key === key && drawn.element === element && drawn.plot) {
            drawn.lines = chart.lines;
            drawn.plot.setData(plotData(chart));
            return;
        }
        if (drawn && drawn.plot) {
            drawn.plot.destroy();
        }
        const entry = { element, key, lines: chart.lines, plot: null };
        charts.set(id, entry);
        if (hasData) {
            entry.plot = createChart(id, chart, element);
        }
    };

    const drawAll = (rebuild) => {
        if (rebuild) {
            charts.forEach((c) => c.plot && c.plot.destroy());
            charts = new Map();
        }
        Object.keys(data.charts || {}).forEach(drawChart);
    };

    const updateStats = () => {
        Object.entries(data.stats || {}).forEach(([id, stat]) => {
            const card = root.querySelector(`[data-stat="${CSS.escape(id)}"]`);
            if (!card) {
                return;
            }
            card.dataset.tone = stat.tone;
            const value = card.querySelector('[data-value]');
            const note = card.querySelector('[data-note]');
            if (value) {
                value.textContent = stat.value;
            }
            if (note) {
                note.textContent = stat.note || '';
            }
        });
    };

    const updateBars = () => {
        Object.entries(data.bars || {}).forEach(([id, bars]) => {
            const list = root.querySelector(`[data-bars-id="${CSS.escape(id)}"]`);
            if (!list) {
                return;
            }
            const largest = Math.max(0, ...bars.rows.map((r) => r.value));
            const items = bars.rows.map((row) => {
                const item = document.createElement('li');
                item.dataset.tone = row.tone;
                const label = document.createElement('span');
                label.className = 'dashboard-bar-label';
                label.textContent = row.label;
                const value = document.createElement('span');
                value.className = 'dashboard-bar-value';
                value.textContent = row.text;
                const meter = document.createElement('meter');
                meter.min = 0;
                meter.max = largest || 1;
                meter.value = Math.max(0, row.value);
                meter.textContent = row.text;
                item.append(label, value, meter);
                return item;
            });
            list.replaceChildren(...items);
            const empty = list.parentElement.querySelector('[data-empty]');
            if (empty) {
                empty.hidden = bars.rows.length > 0;
            }
        });
    };

    const setStatus = (message, state) => {
        const status = root && root.querySelector('[data-dashboard-status]');
        const label = status && status.querySelector('[data-status-text]');
        if (label && message) {
            status.dataset.state = state;
            label.textContent = message;
        }
    };

    // Polling: every data-refresh seconds while the page is visible; a sign-in page instead of JSON ends it.
    const schedule = () => {
        clearTimeout(timer);
        const seconds = Number(root && root.dataset.refresh) || 0;
        if (seconds > 0 && !document.hidden) {
            timer = setTimeout(refresh, (failures > 0 ? Math.min(120, seconds * 2 ** failures) : seconds) * 1000);
        }
    };

    const refresh = async () => {
        const current = root;
        if (!current) {
            return;
        }
        try {
            const response = await fetch(new URL(current.dataset.source, document.baseURI), {
                credentials: 'same-origin',
                headers: { Accept: 'application/json' },
                cache: 'no-store',
            });
            const type = response.headers.get('content-type') || '';
            if (response.status === 401 || response.status === 403 || (response.ok && !type.includes('json'))) {
                setStatus(text('Ended'), 'ended');
                clearTimeout(timer);
                return;
            }
            if (!response.ok) {
                throw new Error(String(response.status));
            }
            const next = await response.json();
            if (current !== root) {
                return; // the page changed while waiting
            }
            data = next;
            failures = 0;
            updateStats();
            updateBars();
            drawAll(false);
            setStatus(text('Updated'), 'live');
        } catch {
            failures++;
            setStatus(text('Failed'), 'error');
        }
        schedule();
    };

    // Times in the browser's zone: the note, and the custom period form (its fields are local times, sent as Unix seconds).
    const localTimes = () => {
        root.querySelectorAll('[data-tz]').forEach((element) => {
            element.textContent = (text('Zone') || 'times in {0}').replace('{0}', zone);
        });
        const form = document.querySelector('form[data-local-range]');
        if (!form || form.dataset.ready) {
            return;
        }
        form.dataset.ready = '1';
        form.querySelectorAll('input[type="datetime-local"]').forEach((input) => {
            const utc = new Date(input.value + ':00Z');
            if (!Number.isNaN(utc.getTime())) {
                input.value = new Date(utc.getTime() - utc.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
            }
        });
        const note = form.querySelector('[data-tz-note]');
        if (note) {
            note.textContent = (text('Zone') || 'times in {0}').replace('{0}', zone);
        }
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            const url = new URL(form.getAttribute('action'), document.baseURI);
            new FormData(form).forEach((value, name) => {
                url.searchParams.append(name, name === 'from' || name === 'to'
                    ? String(Math.floor(new Date(String(value)).getTime() / 1000))
                    : String(value));
            });
            window.location.assign(url.toString());
        });
    };

    const teardown = () => {
        clearTimeout(timer);
        timer = null;
        if (resizeObserver) {
            resizeObserver.disconnect();
            resizeObserver = null;
        }
        charts.forEach((c) => c.plot && c.plot.destroy());
        charts = new Map();
        root = null;
        drawnData = null;
        data = null;
        failures = 0;
    };

    const init = () => {
        const found = document.getElementById('dashboard');
        // Blazor's enhanced navigation updates the page in place; a dashboard that still shows what was drawn stays.
        if (found && found === root && found.dataset.dashboard === drawnData && [...charts.values()].every((c) => c.element.isConnected)) {
            return;
        }
        teardown();
        if (!found) {
            return;
        }
        try {
            data = JSON.parse(found.dataset.dashboard || '{}');
        } catch {
            return;
        }
        root = found;
        drawnData = found.dataset.dashboard;
        localTimes();
        drawAll(true);
        resizeObserver = new ResizeObserver(() => {
            charts.forEach((c) => {
                if (c.plot && c.element.isConnected) {
                    const width = Math.max(260, c.element.clientWidth);
                    c.plot.setSize({ width, height: chartHeight(width) });
                }
            });
        });
        resizeObserver.observe(root);
        schedule();
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (window.Blazor && typeof window.Blazor.addEventListener === 'function') {
        window.Blazor.addEventListener('enhancedload', init);
    }

    // Back on the tab: update at once, then every interval again.
    document.addEventListener('visibilitychange', () => {
        if (root && !document.hidden && Number(root.dataset.refresh) > 0) {
            refresh();
        } else {
            clearTimeout(timer);
        }
    });

    // A theme change (system setting) redraws with the new colours.
    if (window.matchMedia) {
        window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (root) { drawAll(true); } });
    }
})();
