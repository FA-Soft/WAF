// Charts of the Performance page (uPlot), and the live view (SignalR hub hubs/traffic).
// Progressive enhancement: without JavaScript the page shows the same numbers in tables. The data comes from the page
// itself (data-chart, JSON written by the server); texts come from data-text-* attributes in the admin's language.
// Nothing is built from HTML strings, and all files are same-origin, so the strict Content-Security-Policy applies.
(() => {
    'use strict';

    const liveSeconds = 300;
    let root = null;
    let drawnChart = null; // the data-chart of the drawn chart
    let chart = null;
    let latencyChart = null;
    let connection = null;
    let resizeObserver = null;
    let state = null;

    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const lang = () => document.documentElement.lang || undefined;
    const number = (value, digits = 1) =>
        value === null || value === undefined ? '–' : new Intl.NumberFormat(lang(), { maximumFractionDigits: digits }).format(value);
    const percent = (part, total) =>
        new Intl.NumberFormat(lang(), { style: 'percent', minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(total > 0 ? part / total : 0);
    const text = (name) => (root && root.dataset['text' + name]) || '';
    const css = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

    // Opaque fills, so the stacked layers do not mix; bad is hatched and failed dotted, so they differ without colour.
    const fill = (background, color, kind) => {
        const tile = document.createElement('canvas');
        tile.width = 8;
        tile.height = 8;
        const g = tile.getContext('2d');
        g.fillStyle = background;
        g.fillRect(0, 0, 8, 8);
        g.strokeStyle = color;
        g.fillStyle = color;
        g.lineWidth = 1.5;
        if (kind === 'hatch') {
            g.beginPath();
            g.moveTo(-2, 10);
            g.lineTo(10, -2);
            g.stroke();
        } else if (kind === 'dots') {
            g.fillRect(3, 3, 2, 2);
        }
        return g.createPattern(tile, 'repeat');
    };

    const setStatus = (name, stateName) => {
        const status = document.querySelector('#perf-chart ~ [data-live="status"]');
        if (status) {
            status.textContent = text(name);
            status.dataset.state = stateName;
        }
    };

    const setFigure = (name, value) => {
        const element = document.querySelector(`#perf-figures [data-live="${name}"]`);
        if (element) {
            element.textContent = value;
        }
    };

    // Rates per second from the buckets: [start, seconds, good, bad, failed, peak].
    const series = () => {
        const b = state.buckets;
        const rate = (i, value) => (b[i][1] > 0 ? value / b[i][1] : 0);
        const x = b.map((row) => row[0]);
        const good = b.map((row, i) => rate(i, row[2]));
        const bad = b.map((row, i) => rate(i, row[3]));
        const failed = b.map((row, i) => rate(i, row[4]));
        const data = [
            x,
            good.map((v, i) => v + bad[i] + failed[i]), // top of the stack: everything
            bad.map((v, i) => v + failed[i]),
            failed,
        ];
        if (state.hasPeaks) {
            data.push(b.map((row) => row[5]));
        }
        if (state.previous) {
            data.push(b.map((row, i) => (state.previous[i] ? state.previous[i][2] / Math.max(1, state.previous[i][1]) : null)));
        }
        if (state.usual) {
            data.push(b.map((row, i) => (state.usual[i] ? state.usual[i][0] : null)));
        }
        return { data, good, bad, failed };
    };

    // Times in 24-hour notation, whatever the language's habit (no AM/PM): shorter, and the same everywhere.
    const clock = { hourCycle: 'h23' };

    // A moment as an axis label for a chart spanning `span` seconds: a date for long periods, a time (with seconds for
    // short ones) otherwise.
    const timeLabel = (seconds, span) => {
        const moment = new Date(seconds * 1000);
        if (span > 2 * 86400) {
            return moment.toLocaleDateString(lang(), span > 400 * 86400
                ? { year: 'numeric', month: 'short' }
                : { month: 'short', day: 'numeric' });
        }
        return moment.toLocaleTimeString(lang(), span < 600
            ? { ...clock, hour: '2-digit', minute: '2-digit', second: '2-digit' }
            : { ...clock, hour: '2-digit', minute: '2-digit' });
    };

    const moment = (seconds) => new Date(seconds * 1000).toLocaleString(lang(), clock);

    // The width of the widest label of a span, in pixels, measured in the axis font.
    const axisFont = '12px system-ui, -apple-system, "Segoe UI", sans-serif';
    let measure = null;
    const labelWidth = (min, max) => {
        measure = measure || document.createElement('canvas').getContext('2d');
        measure.font = axisFont;
        const span = max - min;
        return Math.max(...[min, (min + max) / 2, max].map((s) => measure.measureText(timeLabel(s, span)).width));
    };

    // Two rows of labels (every other one a line lower) when fewer than ten fit next to each other: twice the room.
    const twoRows = (u, min, max) => u.width < 10 * (labelWidth(min, max) + 16);

    // The time axis: ticks far enough apart that their labels never overlap, in one or two rows.
    const timeAxis = (axis) => ({
        ...axis,
        font: axisFont,
        space: (u, axisIndex, min, max) => (labelWidth(min, max) + 16) / (twoRows(u, min, max) ? 2 : 1),
        values: (u, ticks) => {
            const { min, max } = u.scales.x;
            const labels = ticks.map((tick) => timeLabel(tick, max - min));
            return twoRows(u, min, max) ? labels.map((label, i) => (i % 2 ? '\n' + label : label)) : labels;
        },
        size: (u, values) => (values && values.some((v) => typeof v === 'string' && v.startsWith('\n')) ? 66 : 50),
    });

    const options = (width, values) => {
        const ok = css('--ok', '#1d7a46');
        const danger = css('--danger', '#b3261e');
        const warn = css('--warn', '#8a5a00');
        const muted = css('--muted', '#5b6574');
        const border = css('--border', '#d9dee5');
        const surface = css('--surface', '#ffffff');
        const textColor = css('--text', '#1d2430');
        const okBg = css('--ok-bg', '#e5f4eb');
        const dangerBg = css('--danger-bg', '#fde8e7');
        const warnBg = css('--warn-bg', '#fff4d6');
        const shown = (list) => (u, v, si, i) => (i === null || i === undefined ? '–' : number(list[i]));

        const s = [
            { value: (u, v) => (v === null ? '–' : moment(v)) },
            { label: text('Good'), stroke: ok, width: 1, fill: okBg, value: shown(values.good) },
            { label: text('Bad'), stroke: danger, width: 1, fill: fill(dangerBg, danger, 'hatch'), value: shown(values.bad) },
            { label: text('Failed'), stroke: warn, width: 1, fill: fill(warnBg, warn, 'dots'), value: shown(values.failed) },
        ];
        if (state.hasPeaks) {
            s.push({ label: text('Peak'), stroke: textColor, width: 1, dash: [2, 3], value: (u, v) => number(v, 0) });
        }
        if (state.previous) {
            s.push({ label: text('Previous'), stroke: muted, width: 1.5, dash: [6, 4], value: (u, v) => number(v) });
        }
        if (state.usual) {
            s.push({ label: text('Usual'), stroke: css('--accent', '#1f5fbf'), width: 1.5, dash: [8, 4], value: (u, v) => number(v) });
        }

        const axis = { stroke: textColor, grid: { stroke: border, width: 1 }, ticks: { stroke: border, width: 1 } };
        return {
            width,
            height: chartHeight(width, 220, 300),
            series: s,
            axes: [timeAxis(axis), { ...axis, values: (u, ticks) => ticks.map((t) => number(t)) }],
            scales: { x: { time: true }, y: { range: (u, min, max) => [0, Math.max(1, max * 1.1)] } },
            cursor: { drag: { x: !state.live, y: false, setScale: false } },
            legend: { live: true },
            hooks: {
                setSelect: [
                    (u) => {
                        if (state.live || u.select.width < 8) {
                            return;
                        }
                        const from = Math.floor(u.posToVal(u.select.left, 'x'));
                        const to = Math.ceil(u.posToVal(u.select.left + u.select.width, 'x'));
                        const url = new URL(window.location.href);
                        url.searchParams.set('period', 'custom');
                        url.searchParams.set('from', String(from));
                        url.searchParams.set('to', String(to));
                        window.location.assign(url.toString());
                    },
                ],
            },
            // The chart's own background, for the canvas (theme colours).
            plugins: [background(), failoverBands(state.failovers), usualBand(state)],
        };
    };

    // The chart's own background, for the canvas (theme colours).
    const background = () => ({
        hooks: {
            drawClear: (u) => {
                u.ctx.fillStyle = css('--surface', '#ffffff');
                u.ctx.fillRect(0, 0, u.ctx.canvas.width, u.ctx.canvas.height);
            },
        },
    });

    // Periods in which a route ran on its failover: shaded bands behind the series, with a line on top.
    const failoverBands = (periods) => ({
        hooks: {
            drawAxes: (u) => {
                if (!periods || periods.length === 0) {
                    return;
                }
                const g = u.ctx;
                const { left, top, width, height } = u.bbox;
                const now = Date.now() / 1000;
                g.save();
                for (const [start, end] of periods) {
                    const x0 = Math.max(left, u.valToPos(start, 'x', true));
                    const x1 = Math.min(left + width, u.valToPos(end ?? now, 'x', true));
                    if (x1 <= x0) {
                        continue;
                    }
                    g.fillStyle = css('--warn-bg', '#fff4d6');
                    g.fillRect(x0, top, x1 - x0, height);
                    g.fillStyle = css('--warn', '#8a5a00');
                    g.fillRect(x0, top, x1 - x0, 3 * (window.devicePixelRatio || 1));
                }
                g.restore();
            },
        },
    });

    const decades = (u, splits) => splits.map((v) => (v > 0 && Math.abs(Math.log10(v) - Math.round(Math.log10(v))) < 1e-9 ? v : null));

    // The usual level: a light band from the usual rate up to where a notice of unusual traffic starts.
    const usualBand = (chartState) => ({
        hooks: {
            drawAxes: (u) => {
                const band = chartState.usual;
                if (!band || band.length === 0) {
                    return;
                }
                const xs = u.data[0];
                const g = u.ctx;
                g.save();
                g.beginPath();
                xs.forEach((x, i) => {
                    const px = u.valToPos(x, 'x', true);
                    const py = u.valToPos(Math.min(band[i][1], u.scales.y.max), 'y', true);
                    if (i === 0) {
                        g.moveTo(px, py);
                    } else {
                        g.lineTo(px, py);
                    }
                });
                for (let i = xs.length - 1; i >= 0; i--) {
                    g.lineTo(u.valToPos(xs[i], 'x', true), u.valToPos(band[i][0], 'y', true));
                }
                g.closePath();
                g.fillStyle = css('--info-bg', '#e8f0fc');
                g.fill();
                g.restore();
            },
        },
    });

    // Response times: median, 95th and 99th percentile and what the gateway adds, on a logarithmic scale.
    const drawLatency = () => {
        const element = document.getElementById('perf-latency');
        if (latencyChart) {
            latencyChart.destroy();
            latencyChart = null;
        }
        if (!element || !window.uPlot) {
            return;
        }
        let data;
        try {
            data = JSON.parse(element.dataset.chart || '{}');
        } catch {
            return;
        }
        const points = data.points || [];
        const label = (name) => element.dataset['text' + name] || name;
        const ms = (u, v) => (v === null || v === undefined ? '–' : `${number(v, v < 10 ? 1 : 0)} ms`);
        const textColor = css('--text', '#1d2430');
        const border = css('--border', '#d9dee5');
        const axis = { stroke: textColor, grid: { stroke: border, width: 1 }, ticks: { stroke: border, width: 1 } };
        const width = Math.max(280, element.clientWidth);
        latencyChart = new uPlot({
            width,
            height: chartHeight(width, 200, 260),
            series: [
                { value: (u, v) => (v === null ? '–' : moment(v)) },
                { label: label('P50'), stroke: css('--ok', '#1d7a46'), width: 2, value: ms, spanGaps: false },
                { label: label('P95'), stroke: css('--warn', '#8a5a00'), width: 1.5, value: ms },
                { label: label('P99'), stroke: css('--danger', '#b3261e'), width: 1.5, dash: [4, 3], value: ms },
                { label: label('Gateway'), stroke: css('--accent', '#1f5fbf'), width: 1.5, dash: [2, 3], value: ms },
            ],
            axes: [
                timeAxis(axis),
                {
                    ...axis,
                    // Only the powers of ten (0.1, 1, 10, 100 ms …): a line at every 2, 3 … 9 is too busy.
                    filter: decades,
                    grid: { ...axis.grid, filter: decades },
                    ticks: { ...axis.ticks, filter: decades },
                    values: (u, ticks) => ticks.map((t) => (t === null ? '' : `${number(t, t < 1 ? 1 : 0)}`)),
                },
            ],
            scales: { x: { time: true }, y: { distr: 3, log: 10 } },
            cursor: { drag: { x: false, y: false } },
            plugins: [background(), failoverBands(data.failovers)],
        }, [
            points.map((p) => p[0]),
            points.map((p) => p[1]),
            points.map((p) => p[2]),
            points.map((p) => p[3]),
            points.map((p) => p[4]),
        ], element);
    };

    const draw = () => {
        if (!root || !window.uPlot) {
            return;
        }
        if (chart) {
            chart.destroy();
            chart = null;
        }
        const values = series();
        chart = new uPlot(options(Math.max(280, root.clientWidth), values), values.data, root);
    };

    const update = () => {
        if (!chart) {
            draw();
            return;
        }
        const values = series();
        chart.setData(values.data);
        // The legend reads the component values through closures over the old arrays: rebuild them cheaply.
        chart.series[1].value = (u, v, si, i) => (i == null ? '–' : number(values.good[i]));
        chart.series[2].value = (u, v, si, i) => (i == null ? '–' : number(values.bad[i]));
        chart.series[3].value = (u, v, si, i) => (i == null ? '–' : number(values.failed[i]));
    };

    // Live: one snapshot a second from the hub; the chart keeps the last five minutes.
    const showSnapshot = (snapshot) => {
        const row = [snapshot.second, 1, snapshot.good, snapshot.bad, snapshot.failed, snapshot.total];
        const buckets = state.buckets;
        const at = buckets.findIndex((b) => b[0] === snapshot.second);
        if (at >= 0) {
            buckets[at] = row;
        } else {
            buckets.push(row);
            buckets.sort((a, b) => a[0] - b[0]);
        }
        while (buckets.length > liveSeconds) {
            buckets.shift();
        }

        let good = 0;
        let bad = 0;
        let failed = 0;
        for (const b of buckets) {
            good += b[2];
            bad += b[3];
            failed += b[4];
        }
        setFigure('total', number(snapshot.total, 0));
        setFigure('peak', number(Math.max(0, ...buckets.map((b) => b[2] + b[3] + b[4])), 0));
        setFigure('bad-share', percent(bad, good + bad + failed));
        setFigure('failed-share', percent(failed, good + bad + failed));
        setStatus('Live', 'live');
        update();
        if (snapshot.window) {
            showWindow(snapshot.window);
        }
    };

    const retry = {
        nextRetryDelayInMilliseconds: (context) => Math.min(30000, 1000 * 2 ** Math.min(context.previousRetryCount, 5)),
    };

    const connect = async () => {
        if (!window.signalR) {
            return;
        }
        const current = new signalR.HubConnectionBuilder()
            .withUrl(root.dataset.hub)
            .withAutomaticReconnect(retry)
            .configureLogging(signalR.LogLevel.None)
            .build();
        connection = current;
        const watch = () => current.invoke('Watch', state.route || null);
        current.on('snapshot', showSnapshot);
        current.on('sessionEnded', () => {
            setStatus('Ended', 'ended');
            stopLive();
        });
        current.onreconnecting(() => setStatus('Reconnecting', 'reconnecting'));
        current.onreconnected(() => watch().catch(() => {}));
        setStatus('Connecting', 'connecting');
        try {
            await current.start();
            await watch();
        } catch {
            if (connection === current) {
                setStatus('Reconnecting', 'reconnecting');
                connection = null;
                setTimeout(() => { if (root && !connection && state && state.live) { connect(); } }, 5000);
            }
        }
    };

    const stopLive = () => {
        if (connection) {
            const old = connection;
            connection = null;
            old.stop();
        }
    };

    // Times in the admin's own time zone, with the zone named.
    const localTimes = () => {
        document.querySelectorAll('time[data-local]').forEach((element) => {
            const moment = new Date(element.getAttribute('datetime'));
            if (!Number.isNaN(moment.getTime())) {
                element.textContent = moment.toLocaleString(lang(), clock);
            }
        });
        document.querySelectorAll('[data-tz]').forEach((element) => {
            element.textContent = (text('Zone') || 'times in {0}').replace('{0}', zone);
        });
    };

    // The custom period form: its fields are local times; send them as Unix seconds.
    const customForm = () => {
        const form = document.querySelector('form[data-local-range]');
        if (!form || form.dataset.ready) {
            return;
        }
        form.dataset.ready = '1';
        const toLocalInput = (input) => {
            const utc = new Date(input.value + ':00Z');
            if (!Number.isNaN(utc.getTime())) {
                const local = new Date(utc.getTime() - utc.getTimezoneOffset() * 60000);
                input.value = local.toISOString().slice(0, 16);
            }
        };
        form.querySelectorAll('input[type="datetime-local"]').forEach(toLocalInput);
        const note = form.querySelector('[data-tz-note]');
        if (note) {
            note.textContent = (text('Zone') || 'times in {0}').replace('{0}', zone);
        }
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            const url = new URL(form.getAttribute('action'), document.baseURI);
            new FormData(form).forEach((value, name) => {
                if (name === 'from' || name === 'to') {
                    const moment = new Date(String(value));
                    url.searchParams.append(name, String(Math.floor(moment.getTime() / 1000)));
                } else {
                    url.searchParams.append(name, String(value));
                }
            });
            window.location.assign(url.toString());
        });
    };

    // Pie charts of the breakdown tables (kinds, sources, destinations), with a switch back to the table. The tables
    // stay the source of the numbers: each row has data-count, each table data-total (all bad requests).
    const pieSlices = 7;
    const viewKey = 'waf-performance-breakdown';
    const savedView = () => {
        try {
            return window.localStorage.getItem(viewKey) === 'table' ? 'table' : 'pie';
        } catch {
            return 'pie';
        }
    };
    const saveView = (view) => {
        try {
            window.localStorage.setItem(viewKey, view);
        } catch {
            // Private window or blocked storage: the choice lasts for this page only.
        }
    };

    const palette = () => [1, 2, 3, 4, 5, 6, 7, 8].map((i) => css(`--pie-${i}`, '#888888'));

    const slicesOf = (table) => {
        const rows = [...table.querySelectorAll('tbody tr[data-count]')].map((row) => ({
            label: row.querySelector('th').textContent.trim(),
            count: Number(row.dataset.count) || 0,
            link: row.querySelector('td a[href]:not([title])') || null,
        }));
        const listed = rows.reduce((sum, row) => sum + row.count, 0);
        const total = Math.max(Number(table.dataset.total) || 0, listed);
        const top = rows.slice(0, pieSlices);
        const rest = total - top.reduce((sum, row) => sum + row.count, 0);
        if (rest > 0) {
            top.push({ label: text('Other'), count: rest, link: null, other: true });
        }
        return { slices: top.filter((s) => s.count > 0), total };
    };

    const pieSize = () => (window.innerWidth >= 2200 ? 280 : window.innerWidth >= 1600 ? 240 : 200);

    /** The height of a chart for its width: taller on wide screens, so its shape stays readable. */
    const chartHeight = (width, small, large) => (width < 600 ? small : Math.round(Math.min(large * 1.6, Math.max(large, width * 0.25))));

    const drawPie = (canvas, slices, total) => {
        // Bigger on wide screens, where the blocks have room for it.
        const size = pieSize();
        const ratio = window.devicePixelRatio || 1;
        canvas.width = size * ratio;
        canvas.height = size * ratio;
        canvas.style.width = `${size}px`;
        canvas.style.height = `${size}px`;
        const g = canvas.getContext('2d');
        g.scale(ratio, ratio);
        const colors = palette();
        const surface = css('--surface', '#ffffff');
        let angle = -Math.PI / 2;
        slices.forEach((slice, i) => {
            const sweep = total > 0 ? (slice.count / total) * Math.PI * 2 : 0;
            g.beginPath();
            g.moveTo(size / 2, size / 2);
            g.arc(size / 2, size / 2, size / 2 - 2, angle, angle + sweep);
            g.closePath();
            g.fillStyle = slice.other ? css('--border', '#d9dee5') : colors[i % colors.length];
            g.fill();
            g.strokeStyle = surface; // a gap between the slices
            g.lineWidth = 2;
            g.stroke();
            // The share on the slice when it is large enough to hold it.
            if (sweep > 0.45) {
                const middle = angle + sweep / 2;
                g.fillStyle = slice.other ? css('--text', '#1d2430') : '#ffffff';
                g.font = '600 12px system-ui, sans-serif';
                g.textAlign = 'center';
                g.textBaseline = 'middle';
                g.fillText(percent(slice.count, total), size / 2 + Math.cos(middle) * size * 0.3, size / 2 + Math.sin(middle) * size * 0.3);
            }
            angle += sweep;
        });
        // A ring, so it reads as a whole even when one slice is tiny.
        g.beginPath();
        g.arc(size / 2, size / 2, size * 0.17, 0, Math.PI * 2);
        g.fillStyle = surface;
        g.fill();
    };

    const legendOf = (slices, total) => {
        const colors = palette();
        const list = document.createElement('ul');
        list.className = 'pie-legend';
        slices.forEach((slice, i) => {
            const item = document.createElement('li');
            const swatch = document.createElement('span');
            swatch.className = 'pie-swatch';
            swatch.style.background = slice.other ? css('--border', '#d9dee5') : colors[i % colors.length];
            const label = document.createElement(slice.link ? 'a' : 'span');
            if (slice.link) {
                label.href = slice.link.getAttribute('href'); // "only this"
            }
            label.textContent = slice.label;
            const figures = document.createElement('span');
            figures.className = 'pie-figures';
            figures.textContent = `${number(slice.count, 0)} · ${percent(slice.count, total)}`;
            item.append(swatch, label, figures);
            list.append(item);
        });
        return list;
    };

    // Each breakdown table's pie: its switch, block, canvas and legend, so a live update redraws it in place.
    let pies = new Map();
    let currentView = 'pie';

    const showView = (pie) => {
        const empty = pie.empty;
        pie.switcher.hidden = empty;
        pie.block.hidden = empty || currentView !== 'pie';
        pie.scroll.hidden = empty || currentView === 'pie';
        if (pie.emptyNote) {
            pie.emptyNote.hidden = !empty;
        }
        pie.buttons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.view === currentView)));
    };

    const createPie = (table) => {
        const scroll = table.closest('.table-scroll') || table;
        const section = scroll.parentElement;
        section.querySelectorAll(':scope > .view-switch, :scope > .pie-block').forEach((old) => old.remove());

        const block = document.createElement('div');
        block.className = 'pie-block';
        const canvas = document.createElement('canvas');
        canvas.setAttribute('role', 'img');
        const legend = document.createElement('ul');
        block.append(canvas, legend);

        const switcher = document.createElement('div');
        switcher.className = 'view-switch';
        switcher.setAttribute('role', 'group');
        switcher.setAttribute('aria-label', text('ShowAs'));
        const buttons = ['pie', 'table'].map((view) => {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'button button-secondary';
            button.dataset.view = view;
            button.textContent = text(view === 'pie' ? 'Pie' : 'Table');
            return button;
        });
        switcher.append(...buttons);
        buttons.forEach((button) => button.addEventListener('click', () => {
            saveView(button.dataset.view);
            currentView = button.dataset.view;
            pies.forEach(showView); // every breakdown follows the same choice
        }));

        scroll.before(switcher, block);
        const pie = {
            table, scroll, block, canvas, legend, switcher, buttons, empty: true,
            heading: section.querySelector('h2, h3'),
            emptyNote: section.querySelector(':scope > [data-pie-empty]'),
        };
        pies.set(table, pie);
        return pie;
    };

    // Draws (or redraws) the pie of a table from its rows.
    const renderPie = (table) => {
        const pie = pies.get(table) || createPie(table);
        const { slices, total } = slicesOf(table);
        pie.empty = slices.length === 0;
        if (!pie.empty) {
            const heading = pie.heading ? pie.heading.textContent.trim() : '';
            pie.canvas.setAttribute('aria-label', `${heading}: ${slices.map((s) => `${s.label} ${percent(s.count, total)}`).join(', ')}`);
            drawPie(pie.canvas, slices, total);
            const legend = legendOf(slices, total);
            pie.legend.replaceWith(legend);
            pie.legend = legend;
        }
        showView(pie);
    };

    const setupPies = () => {
        pies = new Map();
        currentView = savedView();
        document.querySelectorAll('table[data-pie]').forEach((table) => {
            table.dataset.pieReady = '1'; // removed by Blazor when it replaces the content (see init)
            // A history table without rows keeps its "none" text; a live one gets its pie when rows arrive.
            if (table.querySelector('tbody tr[data-count]') || table.dataset.livePie) {
                renderPie(table);
            }
        });
    };

    // ---- Live breakdowns: the window of the last minutes, sent with every snapshot ----

    let labels = null;
    const readLabels = () => {
        const element = document.getElementById('perf-labels');
        try {
            labels = element ? JSON.parse(element.textContent || '{}') : {};
        } catch {
            labels = {};
        }
    };
    const label = (group, key) => (labels && labels[group] && labels[group][key]) || key;

    const originName = (country) => {
        if (country === 'unknown') {
            return labels.unknown || country;
        }
        if (country === 'local') {
            return labels.local || country;
        }
        if (country === 'other') {
            return labels.otherCountries || country;
        }
        return label('countries', country);
    };

    const kindName = (kind, name) => {
        const base = label('kinds', kind);
        if (!name) {
            return base;
        }
        const named = (kind === 'AttackBlocked' || kind === 'WouldBeBlocked') ? label('names', name) : name;
        return `${base}: ${named}`;
    };

    const actionLink = (template, source, textValue, title) => {
        const link = document.createElement('a');
        link.href = template.split('__SOURCE__').join(encodeURIComponent(source));
        link.textContent = textValue;
        link.title = title;
        return link;
    };

    // Replaces a live table's rows: [{ label, count, code (shown as code), source (for the action links) }].
    const fillTable = (table, rows, total, shareOf) => {
        const columns = table.querySelectorAll('thead th').length;
        const body = table.tBodies[0] || table.createTBody();
        body.replaceChildren(...rows.map((row) => {
            const tr = document.createElement('tr');
            tr.dataset.count = String(row.count);
            const th = document.createElement('th');
            th.scope = 'row';
            if (row.code) {
                const code = document.createElement('code');
                code.textContent = row.label;
                th.append(code);
            } else {
                th.textContent = row.label;
            }
            const count = document.createElement('td');
            count.textContent = number(row.count, 0);
            const share = document.createElement('td');
            share.textContent = percent(row.count, shareOf);
            tr.append(th, count, share);
            if (columns > 3) {
                const actions = document.createElement('td');
                if (row.source && table.dataset.blockUrl) {
                    actions.className = 'source-actions';
                    actions.append(
                        actionLink(table.dataset.blockUrl, row.source, labels.block || 'Block', labels.blockTitle || ''),
                        ' ',
                        actionLink(table.dataset.rateLimitUrl, row.source, labels.rateLimit || 'Rate limit', labels.rateLimitTitle || ''));
                }
                tr.append(actions);
            }
            return tr;
        }));
        table.dataset.total = String(total);
        renderPie(table);
    };

    const showWindow = (breakdown) => {
        if (!labels) {
            readLabels();
        }
        const live = (name) => document.querySelector(`table[data-live-pie="${name}"]`);
        const origins = breakdown.origins || [];
        const all = origins.reduce((sum, o) => sum + o.good + o.bad + o.failed, 0);
        const byCount = (a, b) => b.count - a.count || String(a.label).localeCompare(String(b.label));

        [['origins-all', (o) => o.good + o.bad + o.failed], ['origins-good', (o) => o.good], ['origins-blocked', (o) => o.bad]].forEach(([name, select]) => {
            const table = live(name);
            if (table) {
                const rows = origins.map((o) => ({ label: originName(o.country), count: select(o) })).filter((r) => r.count > 0).sort(byCount);
                const total = rows.reduce((sum, r) => sum + r.count, 0);
                fillTable(table, rows, total, total);
            }
        });

        const kinds = live('kinds');
        if (kinds) {
            const rows = (breakdown.kinds || [])
                .filter((k) => k.outcome === 'Bad' || k.kind === 'WouldBeBlocked')
                .map((k) => ({ label: kindName(k.kind, k.name), count: k.count }))
                .sort(byCount);
            fillTable(kinds, rows, rows.reduce((sum, r) => sum + r.count, 0), all);
        }

        [['sources-address', breakdown.sources, breakdown.sourceTotal, true, true],
            ['sources-network', breakdown.networks, breakdown.networkTotal, true, true],
            ['sources-country', breakdown.countries, breakdown.countryTotal, false, false],
            ['destinations', breakdown.destinations, breakdown.destinationTotal, true, false]].forEach(([name, list, total, code, actions]) => {
            const table = live(name);
            if (table) {
                const rows = (list || []).map((s) => ({
                    label: name === 'sources-country' ? label('countries', s.source) : s.source,
                    count: s.count,
                    code,
                    source: actions ? s.source : null,
                }));
                fillTable(table, rows, total || 0, Math.max(1, total || 0));
            }
        });
    };

    const teardown = () => {
        stopLive();
        if (resizeObserver) {
            resizeObserver.disconnect();
            resizeObserver = null;
        }
        if (latencyChart) {
            latencyChart.destroy();
            latencyChart = null;
        }
        if (chart) {
            chart.destroy();
            chart = null;
        }
        root = null;
        state = null;
    };

    const init = () => {
        const found = document.getElementById('perf-chart');
        // Blazor's enhanced navigation (a period tab, a source level) updates the page in place: it may keep this
        // element (with new data) and removes what this script added, the pie charts and the marks on their tables.
        // Only a page that still shows what was drawn is left alone.
        const drawn = found && found === root && found.dataset.chart === drawnChart
            && [...document.querySelectorAll('table[data-pie]')].every((table) => table.dataset.pieReady === '1');
        if (drawn) {
            return;
        }
        teardown();
        labels = null; // read again from this page
        if (!found) {
            return;
        }

        root = found;
        drawnChart = found.dataset.chart;
        let data;
        try {
            data = JSON.parse(root.dataset.chart || '{}');
        } catch {
            return;
        }
        state = {
            live: !!data.live,
            route: data.route,
            buckets: data.buckets || [],
            previous: data.previous || null,
            hasPeaks: (data.buckets || []).some((b) => b[5] !== null),
            failovers: data.failovers || [],
            usual: data.usual || null,
        };
        if (state.live) {
            state.hasPeaks = false;
        }

        localTimes();
        customForm();
        if (!state.live) {
            setStatus('', 'off');
            const status = document.querySelector('#perf-chart ~ [data-live="status"]');
            if (status) {
                status.hidden = true;
            }
        }
        draw();
        drawLatency();
        setupPies();
        resizeObserver = new ResizeObserver(() => {
            if (chart && root) {
                const width = Math.max(280, root.clientWidth);
                chart.setSize({ width, height: chartHeight(width, 220, 300) });
            }
            const latency = document.getElementById('perf-latency');
            if (latencyChart && latency) {
                const width = Math.max(280, latency.clientWidth);
                latencyChart.setSize({ width, height: chartHeight(width, 200, 260) });
            }
        });
        resizeObserver.observe(root);
        if (state.live) {
            connect();
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    if (window.Blazor && typeof window.Blazor.addEventListener === 'function') {
        window.Blazor.addEventListener('enhancedload', init);
    }

    // A theme change (system setting) redraws with the new colours.
    if (window.matchMedia) {
        window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (state) { draw(); drawLatency(); setupPies(); } });
    }
})();
