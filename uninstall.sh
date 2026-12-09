#!/system/bin/sh
MODDIR=${0%/*}
case "$MODDIR" in
  ""|"$0"|".")
    if [ -d "/data/adb/modules/teleweb" ]; then
      MODDIR="/data/adb/modules/teleweb"
    elif [ -d "/data/adb/modules_update/teleweb" ]; then
      MODDIR="/data/adb/modules_update/teleweb"
    else
      MODDIR="$(dirname "$(readlink -f "$0" 2>/dev/null || realpath "$0" 2>/dev/null || echo "$0")")"
    fi
    ;;
esac

export TELEWEB_DIR=/data/adb/teleweb
export TELEWEB_MOD="$MODDIR"

# Stop verified supervisor first so it cannot respawn tgws while tearing down
if [ -f "$TELEWEB_DIR/supervisor.pid" ]; then
  SPID=$(cat "$TELEWEB_DIR/supervisor.pid" 2>/dev/null | tr -d '\r\n ')
  if [ -n "$SPID" ] && [ -d "/proc/$SPID" ] && grep -a -q "service.sh" "/proc/$SPID/cmdline" 2>/dev/null; then
    kill "$SPID" >/dev/null 2>&1 || true
    sleep 1
    kill -9 "$SPID" >/dev/null 2>&1 || true
  fi
fi

[ -x "$MODDIR/bin/tgws" ] && "$MODDIR/bin/tgws" stop >/dev/null 2>&1 || true

# Clean up NAT chains & jumps unconditionally in case binary is already gone
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  for ch in TELEWEB TELEWEB_OUT; do
    for i in 1 2 3 4 5 6 7 8; do
      "$ipt" -t nat -D OUTPUT -j "$ch" 2>/dev/null || break
    done
  done
  for i in 1 2 3 4 5 6 7 8; do
    "$ipt" -t nat -D OUTPUT -m owner ! --uid-owner 0 -j TELEWEB 2>/dev/null || break
  done
  for i in 1 2 3 4 5 6 7 8; do
    "$ipt" -t nat -D PREROUTING -p tcp -j TELEWEB 2>/dev/null || break
  done
  for i in 1 2 3 4 5 6 7 8; do
    "$ipt" -t nat -D PREROUTING -j TELEWEB 2>/dev/null || break
  done
  for ch in TELEWEB_OUT TELEWEB; do
    "$ipt" -t nat -F "$ch" 2>/dev/null || true
    "$ipt" -t nat -X "$ch" 2>/dev/null || true
  done
done

for i in 1 2 3 4; do
  iptables -t mangle -D OUTPUT -p udp -m multiport --dports 3478,596:599 -m comment --comment "teleweb-calls" -j RETURN 2>/dev/null || break
done
for i in 1 2 3 4; do
  ip6tables -t mangle -D OUTPUT -p udp -m multiport --dports 3478,596:599 -m comment --comment "teleweb-calls" -j RETURN 2>/dev/null || break
done
for i in 1 2 3 4; do
  iptables -t mangle -D PREROUTING -p udp -m multiport --dports 3478,596:599 -m comment --comment "teleweb-calls" -j RETURN 2>/dev/null || break
done
for i in 1 2 3 4; do
  ip6tables -t mangle -D PREROUTING -p udp -m multiport --dports 3478,596:599 -m comment --comment "teleweb-calls" -j RETURN 2>/dev/null || break
done
for i in 1 2 3 4; do
  iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -m comment --comment "teleweb-mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || break
done
for i in 1 2 3 4; do
  ip6tables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -m comment --comment "teleweb-mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || break
done
for cidr in 2001:b28::/32 2001:67c:4e8::/48 2a0a:f280::/32 2001:b88::/32; do
  for ch in OUTPUT FORWARD; do
    for i in 1 2 3 4; do
      ip6tables -t filter -D "$ch" -p tcp -d "$cidr" -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || break
    done
    for i in 1 2 3 4; do
      ip6tables -t filter -D "$ch" -p tcp -d "$cidr" -m owner ! --uid-owner 0 -j DROP 2>/dev/null || break
    done
    for i in 1 2 3 4; do
      ip6tables -t filter -D "$ch" -p tcp -d "$cidr" -j REJECT --reject-with tcp-reset 2>/dev/null || break
    done
    for i in 1 2 3 4; do
      ip6tables -t filter -D "$ch" -p tcp -d "$cidr" -j DROP 2>/dev/null || break
    done
  done
done

# Restore stock tether BPF offload props if we modified them
settings delete global tether_offload_disabled >/dev/null 2>&1 || true
device_config delete tethering override_bpf_offload >/dev/null 2>&1 || true

rm -rf /data/adb/teleweb

