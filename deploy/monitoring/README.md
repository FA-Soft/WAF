# Monitoring: Grafana dashboards, Prometheus alert rules, and a stack to run them

Everything here is explained in [docs/monitoring.md](../../docs/monitoring.md). In short:

```bash
cp .env.example .env && nano .env      # set GRAFANA_ADMIN_PASSWORD
docker compose up -d                   # Prometheus and Grafana; Grafana on http://127.0.0.1:3000
```

or, without Docker on Ubuntu, Debian or a Raspberry Pi: `sudo ./install-monitoring.sh --grafana-password '<password>'`.

The Monitoring page of the admin UI offers this folder as a zip with your gateway's address and token filled in.
Change the dashboards in `grafana/make-dashboards.py` (then run it), never in the JSON; test the rules with
`promtool test rules prometheus/alerts.test.yml`.
