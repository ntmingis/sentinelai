#!/usr/bin/env bash
# LAB ONLY. Default-deny egress for containers without touching the host firewall: every app sits alone on an internal Docker
# network, and its only route out is a gateway container whose own network namespace holds the nftables table.
# Rollback: "labctl.sh down" removes the gateway and the lab networks; nothing on the host was changed.
set -euo pipefail
cd "$(dirname "$0")"
P=sgw; GW=$P-gw; IMG=$P-gateway:lab; UP=$P-uplink

nft_gw() { docker exec "$GW" nft "$@"; }
addr() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }

case "${1:-}" in
  up)                                   # up: build the image, start the gateway with an empty set
    docker build -q -t "$IMG" . >/dev/null
    docker network create "$UP" >/dev/null
    # the policy is loaded before forwarding is switched on, so there is no moment without it
    docker run -d --name "$GW" --network "$UP" --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
      --sysctl net.ipv4.ip_forward=0 --sysctl net.ipv6.conf.all.disable_ipv6=1 "$IMG" >/dev/null
    docker exec -i "$GW" nft -f - < gateway.nft
    docker run --rm --network "container:$GW" --privileged "$IMG" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
    ;;
  app)                                  # app NAME IMAGE [CMD...]: one app on its own internal network (kept if it is there already)
    name=$P-$2; image=$3; shift 3
    # isolated: the host itself gets no address on this bridge. Without it the app reaches the host's own services (measured: SSH).
    if ! docker network inspect "$name" >/dev/null 2>&1; then
      docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$name" >/dev/null
      docker network connect "$name" "$GW"
    fi
    docker run -d --name "$name" --network "$name" --cap-drop NET_ADMIN --cap-drop NET_RAW --security-opt no-new-privileges \
      ${SGW_DNS:+--dns "$SGW_DNS"} "$image" "$@" >/dev/null
    # set from outside: the app has no NET_ADMIN and cannot change its route. After a restart it has no route: closed.
    docker run --rm --network "container:$name" --cap-add NET_ADMIN "$IMG" ip route replace default via "$(addr "$GW" "$name")"
    ;;
  open|close)                           # open NAME DST PROTO PORT [BYTES] | close NAME DST PROTO PORT
    # BYTES: what may leave in all, 1 MB unless given, "none" leaves it to v13_gateway_budget. For the lab: nobody signed this
    path="$(addr "$P-$2" "$P-$2") . $3 . $4 . $5"; name="lab_${2}_${3//./_}_$4_$5"
    if [ "$1" = open ]; then
      [ "${6:-}" = none ] || printf '%s\n' "add quota inet sentinel_budget $name { ${6:-1000000} bytes }" \
        "add element inet sentinel_budget budgets { $path : \"$name\" }" | docker exec -i "$GW" nft -f -
      nft_gw add element inet sentinel_access allowed "{ $path }"
    else
      # each table by itself: the entry in the second one may belong to v13_gateway_budget, and one that is missing must not keep the other (D-319)
      nft_gw delete element inet sentinel_budget budgets "{ $path }" 2>/dev/null || true
      nft_gw delete quota inet sentinel_budget "$name" 2>/dev/null || true
      nft_gw delete element inet sentinel_access allowed "{ $path }" 2>/dev/null || true
      # the kernel is asked for this very path, not a text for something like it. Closed is only what the kernel says it does not have (D-320)
      for where in "sentinel_access allowed" "sentinel_budget budgets"; do
        # shellcheck disable=SC2086
        if said=$(nft_gw get element inet $where "{ $path }" 2>&1); then echo "STILL OPEN: $path in $where" >&2; exit 1; fi
        case "$said" in *"No such file or directory"*) ;; *) echo "NOT KNOWN whether $path is closed in $where: $said" >&2; exit 1 ;; esac
      done
      # "no such file" is also the answer when the whole table is gone, and then nothing refuses anything (D-321)
      for table in sentinel_access sentinel_budget; do
        said=$(nft_gw list chain inet "$table" forward 2>&1) || said="gone or not readable: $said"
        case "$said" in *"hook forward"*"policy drop;"*) ;; *) echo "NOT CLOSED: $table does not refuse: $said" >&2; exit 1 ;; esac
      done
    fi
    ;;
  show) nft_gw list ruleset ;;
  down)
    mapfile -t boxes < <(docker ps -aq --filter "name=^$P-")
    [ ${#boxes[@]} -eq 0 ] || docker rm -f "${boxes[@]}" >/dev/null
    mapfile -t nets < <(docker network ls -q --filter "name=^$P-")
    [ ${#nets[@]} -eq 0 ] || docker network rm "${nets[@]}" >/dev/null
    ;;
  *) echo "usage: labctl.sh up | app NAME IMAGE [CMD...] | open NAME DST PROTO PORT [BYTES] | close NAME DST PROTO PORT | show | down" >&2; exit 2 ;;
esac
