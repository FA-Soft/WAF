#!/bin/sh
# keepalived notify script (step 74), OPTIONAL: when this gateway takes over the shared address (MASTER), make it the
# primary of the pair, so configuration changes can be made on it at once. Without this script you promote it yourself
# (High availability page, or "sudo wafctl ha promote") after a failover.
#
# Use it only when you accept that, after the old primary comes back, both act as primary for a moment: the gateway with
# the older configuration then refuses changes until you make it the standby again (High availability page). That keeps
# the pair from drifting apart, but a short network split can make the roles flip.
#
# keepalived calls: waf-notify.sh <GROUP|INSTANCE> <name> <MASTER|BACKUP|FAULT> <priority>
state="$3"
if [ "$state" = "MASTER" ]; then
    role=$(/usr/local/bin/wafctl ha status 2>/dev/null)
    case "$role" in
        *"standby of"*) /usr/local/bin/wafctl ha promote ;;
    esac
fi
exit 0
