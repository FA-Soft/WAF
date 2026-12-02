# High availability: two gateways as a pair

Two gateways can run as an **active-passive pair**, so the sites behind them stay up when one machine fails or is
updated. One is the **primary**: you make every change there. The other is the **standby**: it receives every change
within seconds and serves traffic exactly like the primary when traffic reaches it. Moving traffic to the standby when
the primary fails is the network's job: keepalived with a shared address (Linux), a load balancer, Windows NLB or DNS.

```text
                    shared address 192.0.2.10 (keepalived)
                     │
         ┌───────────┴───────────┐
   ┌─────┴──────┐  port 8901  ┌──┴─────────┐
   │  primary   │────────────▶│  standby   │
   │  gw-a      │ mutual TLS  │  gw-b      │
   └─────┬──────┘             └──┬─────────┘
         └──────── backends ─────┘
```

## What you need

- Two gateways of the same version, each installed as usual (`install.sh` or the Windows installer), each with its own
  admin account at first.
- Both can reach the same backends.
- Port **8901/TCP** open between the two machines only (`Gateway:HighAvailability:Port`; `0` switches the feature
  off). The gateways open it only while they are paired or a pairing is open, and they accept no other client on it.
- For automatic failover on Linux: keepalived on both machines, on the same network, and one free address for the
  shared address. On Windows: a load balancer in front of both, Windows NLB, or DNS with a short TTL.

## Pair them

1. On the gateway whose configuration you keep (the primary): **High availability** → **Show a pairing code**. The
   code is valid for 10 minutes and works once.
2. On the other gateway: **High availability** → **Join as standby**, with the primary's address on the network
   between the two (add `:port` when it is not 8901) and the code.
3. The standby's configuration, certificates, users, settings, signature pack, IP lists, bans and sign-ins are
   replaced by the primary's within seconds. Its users are the primary's from then on: sign in there with your account
   of the primary (and its two-factor code).

Pairing exchanges the two gateways' own certificates. The code proves the exchange in both directions, so a machine in
between without the code cannot pair or listen in. The certificates are kept in `ha.json` in each data folder,
encrypted with that gateway's own keys. `ha.json` is not part of backups or exports.

## What is replicated, and what is not

| Copied from primary to standby | When |
|---|---|
| The active configuration (routes, rules, rate limits, attack detection, settings), as a new version on the standby | At once after every change, and at every check |
| The audit log | At every check |
| Certificates with their keys, the Let's Encrypt account | At every check (15 seconds) |
| Users, teams, roles, password hashes, two-factor keys and recovery codes, invitations, remote access settings | At every check |
| E-mail, AI and location settings, with their keys | At every check |
| Sign-in sessions of protected routes (visitors stay signed in) | At every check |
| Bans | At once, and at every check |
| The installed signature pack (verified again on the standby) | At every check |
| The downloaded IP lists | At every check, when newer |

Secrets cross the channel decrypted only inside its mutual TLS, and the standby encrypts them with its own keys before
storing them.

**Stays on each gateway:** the request log (`events.db`), the traffic counts (`metrics.db`), the rate-limit counters,
the location cache (`locations.db`) and the login history. After a failover these start from what the standby saw
itself; a client at its rate limit gets a fresh allowance on the other machine.

## What the standby does

- It serves traffic with the same rules, certificates and backends, whenever traffic reaches it.
- Its admin UI shows a banner ("This is the standby of …") and refuses configuration changes of its own.
- It does not talk to Let's Encrypt: the primary renews the certificates, and the standby receives them.
- The dashboard shows the pair on both gateways: role, in sync or how many versions behind, last contact.
- When the pair has been out of sync or out of contact for more than **5 minutes**, the dashboard shows a red alert,
  and the service log gets one warning (and one line when it is in sync again). A failover at that moment would run an
  older configuration.

## Failover on Linux with keepalived

The package contains a ready example in `keepalived/`: a configuration for each gateway, a health check and an
optional notify script. keepalived gives the shared address to the gateway with the highest priority whose health
check passes; the check asks `/healthz` on the admin listener and fails when the gateway refuses public traffic.

On **both** gateways:

```sh
sudo apt install keepalived
cd wafgateway-linux-arm64/keepalived        # the unpacked package
sudo install -m 0755 waf-check.sh waf-notify.sh /etc/keepalived/
```

On the **primary**: `sudo cp keepalived-primary.conf /etc/keepalived/keepalived.conf`; on the **standby**:
`sudo cp keepalived-standby.conf /etc/keepalived/keepalived.conf`. In both files, change the four values marked
`CHANGE` to the same values: the network interface (`ip -br addr` shows it), a `virtual_router_id` that no other VRRP
group on the network uses, a short password, and the shared address. Then `sudo systemctl enable --now keepalived`.

- Point DNS (or the router's port forwarding) at the **shared address**, not at either machine.
- A failover takes about three seconds: one VRRP advertisement a second, and a gateway whose health check fails twice
  (two checks, two seconds apart) gives the address up.
- `nopreempt` keeps a returning primary from taking the address back: traffic stays on the gateway that has it until
  you move it, for example by restarting keepalived on that one.
- **Promotion is your decision by default.** After a failover, the standby serves traffic but refuses configuration
  changes until you promote it (**Promote to primary**, or `sudo wafctl ha promote`). To promote automatically when it
  takes the address, enable the `notify` line in `keepalived.conf` (see the warning in `waf-notify.sh`).

Check it: `ip -br addr` on the primary lists the shared address; `sudo journalctl -u keepalived` shows the transitions.

## Failover on Windows

Windows has no keepalived. Choose one of:

- **A load balancer** in front of both gateways (a hardware or cloud load balancer, or a router that can), with a
  health check on each gateway's public port, and the standby as backup only.
- **Windows Network Load Balancing** in unicast or multicast mode with one host priority per gateway (the primary
  highest), so only one serves at a time.
- **DNS with a short TTL** (60 seconds or less) that you, or a monitoring tool, point at the standby when the primary is
  down. The slowest, but needs nothing else.

`/healthz` answers only on the admin listener (127.0.0.1); a load balancer checks the public port instead, or a small
local task forwards the health state.

## After a failover

1. Traffic is on the standby. Promote it: **High availability** → **Promote to primary**, or on its machine
   `sudo wafctl ha promote` (Windows: `wafctl ha promote` as Administrator). Changes can then be made on it.
2. Repair the old primary. When it comes back, both act as primary: the dashboards say so, and the one with the older
   configuration refuses changes ("Both gateways act as primary …").
3. On the old primary, choose **Become the standby of …**. It takes over the new primary's configuration, certificates,
   users and the rest, and the pair is whole again, the other way round.

To swap the roles back later: on the current primary, choose **Become the standby of …**; on the other, **Promote to
primary**; then move the shared address (restart keepalived on the one that holds it).

## Updates, one gateway at a time

1. Update the **standby** first (`install.sh` / the Windows installer). It keeps serving nothing meanwhile, and catches
   up with the primary when it is back.
2. Move traffic to the standby (restart keepalived on the primary), promote the standby, and make the old primary its
   standby.
3. Update the old primary. It comes back as the standby.

Both gateways should run the same version: a newer configuration format from the primary may be refused by an older
standby (the High availability page then shows why).

## Try it

The acceptance test of a pair, with two Raspberry Pis and keepalived:

1. Pair them and set up keepalived as above. Open a site through the shared address; sign in to a protected route.
2. Make a change on the primary (for example a rule); check on the standby's dashboard that it is in sync within
   seconds.
3. Pull the network cable of the primary. Within a few seconds the site answers again through the shared address, from
   the standby, with the same routes, rules and certificate, and you are still signed in to the protected route.
4. Promote the standby; plug the cable back in; make the old primary the standby.

## When something is wrong

| You see | Do this |
|---|---|
| "The other gateway could not be reached" | Is port 8901 open between the two? Is the address the one on the network between them? |
| "The pairing code is wrong or has expired" | Show a new code on the primary and use it within 10 minutes. |
| The standby is behind and the error names a version | Usually different gateway versions: update both to the same version. |
| Both act as primary | Choose **Become the standby of …** on the one that should follow. |
| `ha.json cannot be read` in the service log | The gateway runs unpaired: end the pairing on the other gateway and pair the two again. |
| The shared address stays on a failed gateway | `sudo journalctl -u keepalived`; check that `waf-check.sh` runs (`sudo /etc/keepalived/waf-check.sh; echo $?`). |

`wafctl ha status` shows the role and the other gateway from the command line.

## Security

The replication channel, what crosses it and how it is protected are described in the
[security review](security-review.md#replication-channel-step-74-parts-1-to-3). In short: whoever controls the
primary's admin UI controls both gateways; the standby accepts nothing from anyone else, and never sends configuration
to the primary.
