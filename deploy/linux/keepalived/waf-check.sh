#!/bin/sh
# keepalived health check of the WAF gateway (step 74): succeeds while the gateway's WAF engine is active.
# /healthz answers on the admin listener (loopback only); "Healthy" means public traffic is judged and served,
# "Degraded" that the gateway refuses it (fail-closed), which must move the shared address to the other gateway.
# Change the port when Gateway:Endpoints:AdminPort is not 8900.
curl --silent --fail --max-time 2 http://127.0.0.1:8900/healthz | grep -qx Healthy
