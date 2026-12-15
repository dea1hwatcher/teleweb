#!/system/bin/sh
# TeleWEB - Transparent WSS proxy for Telegram
# Shared shell library for Magisk / KernelSU / APatch

MOD_ID="teleweb"
TELEWEB_DIR="/data/adb/teleweb"
export TELEWEB_DIR
export PATH=/system/bin:/system/xbin:/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:$PATH
export GOGC=50

LOCK_DIR="$TELEWEB_DIR/supervisor.lock"
SUP_PID_FILE="$TELEWEB_DIR/supervisor.pid"
BOOT_ID_FILE="$TELEWEB_DIR/boot.id"
SUPERVISOR_LOG="$TELEWEB_DIR/supervisor.log"
DAEMON_LOG="$TELEWEB_DIR/daemon.log"
TGWS_LOG="$TELEWEB_DIR/tgws.log"
WATCHDOG_LOG="$TELEWEB_DIR/watchdog.log"

# Timestamped logging to supervisor log
log_msg() {
  local lvl="$1"
  shift
  mkdir -p "$TELEWEB_DIR" 2>/dev/null
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$lvl] $*" >> "$SUPERVISOR_LOG"
}

# Run command with optional timeout without falling back to an untimed re-execution on timeout.
run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  else
    "$@"
  fi
}

is_module_enabled() {
  [ ! -f "$TELEWEB_DIR/enabled" ] && return 0
  [ "$(cat "$TELEWEB_DIR/enabled" 2>/dev/null | tr -d '\r\n ')" != "0" ]
}

# Verify if a given PID matches the expected executable/script
proc_matches() {
  local p="$1"
  local pat="$2"
  [ -n "$p" ] && [ -d "/proc/$p" ] || return 1
  grep -a -q "$pat" "/proc/$p/cmdline" 2>/dev/null
}

# Return verified PID of running supervisor
supervisor_pid() {
  if [ -f "$SUP_PID_FILE" ]; then
    local p
    p="$(cat "$SUP_PID_FILE" 2>/dev/null | tr -d '\r\n ')"
    if proc_matches "$p" "service.sh"; then
      echo "$p"
      return 0
    fi
    rm -f "$SUP_PID_FILE"
  fi
  return 1
}

# Atomic supervisor lock acquisition (prevents multiple parallel supervisors)
acquire_supervisor_lock() {
  local i=0
  while [ "$i" -lt 10 ]; do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
      echo $$ > "$LOCK_DIR/pid"
      echo $$ > "$SUP_PID_FILE"
      return 0
    fi
    local lp
    lp="$(cat "$LOCK_DIR/pid" 2>/dev/null | tr -d '\r\n ')"
    if [ -n "$lp" ] && proc_matches "$lp" "service.sh"; then
      return 1
    fi
    if [ -z "$lp" ] && [ "$i" -eq 0 ]; then
      # Brief pause in case a racing starter just created LOCK_DIR before writing pid
      i=$((i + 1))
      sleep 1
      continue
    fi
    log_msg "WARN" "Удаление устаревшей блокировки супервизора (PID=${lp:-empty})"
    rm -rf "$LOCK_DIR"
    i=$((i + 1))
  done
  return 1
}

# Release supervisor lock
release_supervisor_lock() {
  rm -rf "$LOCK_DIR"
  rm -f "$SUP_PID_FILE"
}

# Detect kernel reboot via boot_id and purge stale PIDs and locks
reset_stale_boot_state() {
  local cur_boot=""
  if [ -f "/proc/sys/kernel/random/boot_id" ]; then
    cur_boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r\n ')"
  fi
  local old_boot=""
  [ -f "$BOOT_ID_FILE" ] && old_boot="$(cat "$BOOT_ID_FILE" 2>/dev/null | tr -d '\r\n ')"

  if [ -n "$cur_boot" ] && [ "$cur_boot" != "$old_boot" ]; then
    log_msg "INFO" "Обнаружен новый boot_id ($cur_boot != $old_boot). Сброс устаревших PID и блокировок..."
    rm -rf "$LOCK_DIR"
    rm -f "$SUP_PID_FILE" "$TELEWEB_DIR/tgws.pid" "$TELEWEB_DIR/watchdog.pid"
    mkdir -p "$TELEWEB_DIR" 2>/dev/null
    echo "$cur_boot" > "$BOOT_ID_FILE"
    chmod 0600 "$BOOT_ID_FILE" 2>/dev/null
  fi
}

# Locate SuSFS (KernelSU / APatch / Magisk) kernel integration CLI tool
find_susfs_bin() {
  local b
  for b in /data/adb/ksu/bin/ksu_susfs \
           /data/adb/ap/bin/ksu_susfs \
           /data/adb/ap/bin/ap_susfs \
           /data/adb/bin/ksu_susfs \
           /system/bin/ksu_susfs; do
    if [ -x "$b" ]; then
      echo "$b"
      return 0
    fi
  done
  if command -v ksu_susfs >/dev/null 2>&1; then
    command -v ksu_susfs
    return 0
  fi
  return 1
}

# Check if stealth / root-hiding mode is active
is_stealth_enabled() {
  [ -f "$TELEWEB_DIR/stealth" ] && return 0
  [ -f "$TELEWEB_DIR/no_stealth" ] && return 1
  # Auto-enable when SuSFS kernel hiding subsystem is detected
  if [ -n "$(find_susfs_bin)" ]; then
    return 0
  fi
  return 1
}

# Reset module.prop description to static clean default
reset_description_to_default() {
  local prop=""
  if [ -d "/data/adb/modules/teleweb" ]; then
    prop="/data/adb/modules/teleweb/module.prop"
  elif [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
    prop="$MODDIR/module.prop"
  fi
  [ -f "$prop" ] && [ -w "$prop" ] || return 0

  local d="Прозрачный WSS-транспорт для Telegram (DC1-DC5)"
  local desc_current
  desc_current=$(grep "^description=" "$prop" 2>/dev/null)
  if [ "$desc_current" = "description=$d" ]; then
    return 0
  fi

  local tmp="$TELEWEB_DIR/module.prop.$$"
  if awk -v d="$d" 'BEGIN { done = 0 } /^description=/ { print "description=" d; done = 1; next } { print }
    END { if (!done) print "description=" d }' "$prop" > "$tmp" 2>/dev/null; then
    chmod 0644 "$tmp" 2>/dev/null
    mv -f "$tmp" "$prop" 2>/dev/null
  fi
  rm -f "$tmp" 2>/dev/null
}

# Apply SuSFS kernel-level hiding and SELinux context hardening
apply_susfs_hiding() {
  is_stealth_enabled || return 0
  local mod_path="${1:-$MODDIR}"
  [ -z "$mod_path" ] && mod_path="/data/adb/modules/teleweb"
  local susfs_bin
  susfs_bin="$(find_susfs_bin)"

  # Apply standard system_file SELinux context to eliminate suspicious labels (e.g. magisk_file)
  chcon -R u:object_r:system_file:s0 "$TELEWEB_DIR" 2>/dev/null || true
  if [ -d "$mod_path" ]; then
    chcon -R u:object_r:system_file:s0 "$mod_path" 2>/dev/null || true
  fi

  [ -n "$susfs_bin" ] || return 0

  # Register paths in SuSFS kernel driver without duplicate entries when MODDIR matches
  local seen_paths=""
  local p
  for p in "$TELEWEB_DIR" "$mod_path" /data/adb/modules/teleweb /data/adb/modules_update/teleweb; do
    [ -e "$p" ] || continue
    case "$seen_paths" in
      *"|$p|"*) continue ;;
    esac
    seen_paths="${seen_paths}|${p}|"
    "$susfs_bin" add_sus_path "$p" >/dev/null 2>&1 || true
    "$susfs_bin" add_sus_mount "$p" >/dev/null 2>&1 || true
    "$susfs_bin" add_try_umount "$p" 1 >/dev/null 2>&1 || true
    "$susfs_bin" add_sus_kstat "$p" >/dev/null 2>&1 || true
  done
}

# Atomically update description in module.prop
update_description() { # running | active | error | failed | stopped | disabled
  if is_stealth_enabled; then
    reset_description_to_default
    return 0
  fi

  local prop=""
  if [ -d "/data/adb/modules/teleweb" ]; then
    prop="/data/adb/modules/teleweb/module.prop"
  elif [ -n "$MODDIR" ] && [ -d "$MODDIR" ]; then
    prop="$MODDIR/module.prop"
  fi
  [ -f "$prop" ] && [ -w "$prop" ] || return 0

  local d=""
  case "$1" in
    running|active)
      d="status: active ✅ | WSS · DC1-DC5" ;;
    error|failed)
      d="status: failed ⚠️" ;;
    *)
      d="status: disabled ❌" ;;
  esac

  local desc_current
  desc_current=$(grep "^description=" "$prop" 2>/dev/null)
  if [ "$desc_current" = "description=$d" ]; then
    return 0
  fi

  local tmp="$TELEWEB_DIR/module.prop.$$"
  if awk -v d="$d" 'BEGIN { done = 0 } /^description=/ { print "description=" d; done = 1; next } { print }
    END { if (!done) print "description=" d }' "$prop" > "$tmp" 2>/dev/null; then
    chmod 0644 "$tmp" 2>/dev/null
    mv -f "$tmp" "$prop" 2>/dev/null
  fi
  rm -f "$tmp" 2>/dev/null
  return 0
}

# Post native Android status notification via cmd notification
notify_user() {
  local title="$1"
  local text="$2"
  local tag="${3:-teleweb_status}"
  if [ -x "/system/bin/cmd" ] || command -v cmd >/dev/null 2>&1; then
    # UID 2000 (shell) has permission to post system notifications without an APK
    su -lp 2000 -c "cmd notification post -S bigtext -t '$title' '$tag' '$text'" >/dev/null 2>&1 || \
      cmd notification post -S bigtext -t "$title" "$tag" "$text" >/dev/null 2>&1 || true
  fi
}

# Early boot readiness: only requires /data packages.list or iptables/netd instead of full UI boot.
wait_for_network_ready() {
  local count=0
  local ipt_bin=""
  for b in /system/bin/iptables /system/xbin/iptables /vendor/bin/iptables; do
    [ -x "$b" ] && ipt_bin="$b" && break
  done
  [ -z "$ipt_bin" ] && command -v iptables >/dev/null 2>&1 && ipt_bin="iptables"
  while [ "$count" -lt 20 ]; do
    if [ -f /data/system/packages.list ] || { [ -n "$ipt_bin" ] && "$ipt_bin" -t nat -S OUTPUT >/dev/null 2>&1; }; then
      break
    fi
    sleep 1
    count=$((count + 1))
  done
}

# Full Android system boot wait (for pm/cmd notification & telephony RAT actions)
wait_for_boot() {
  local count=0
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$count" -lt 45 ]; do
    sleep 2
    count=$((count + 1))
  done

  count=0
  while [ "$count" -lt 15 ]; do
    if [ -f /data/system/packages.list ]; then
      break
    fi
    if run_with_timeout 2 pm path android >/dev/null 2>&1; then
      break
    fi
    sleep 1
    count=$((count + 1))
  done
}

# Attempt to launch WebUI via standalone managers
launch_webui() {
  local has_ksuwebui=0
  local has_mmrl=0
  if [ -f /data/system/packages.list ]; then
    grep -q "io.github.a13e300.ksuwebui" /data/system/packages.list 2>/dev/null && has_ksuwebui=1
    grep -q "com.dergoogler.mmrl.wx" /data/system/packages.list 2>/dev/null && has_mmrl=1
  else
    run_with_timeout 2 pm path io.github.a13e300.ksuwebui >/dev/null 2>&1 && has_ksuwebui=1
    run_with_timeout 2 pm path com.dergoogler.mmrl.wx >/dev/null 2>&1 && has_mmrl=1
  fi

  if [ "$has_ksuwebui" = "1" ]; then
    am start -n "io.github.a13e300.ksuwebui/.WebUIActivity" -e id "teleweb" >/dev/null 2>&1
    return 0
  elif [ "$has_mmrl" = "1" ]; then
    am start -n "com.dergoogler.mmrl.wx/.ui.activity.webui.WebUIActivity" -e MOD_ID "teleweb" >/dev/null 2>&1
    return 0
  fi
  return 1
}

# Quick on-demand network latency (RTT) measurement
check_latency() {
  local targets="1.1.1.1 cloudflare.com dns.google"
  if [ -s "$TELEWEB_DIR/custom-cf-worker" ]; then
    local w
    w=$(head -n 1 "$TELEWEB_DIR/custom-cf-worker" 2>/dev/null | tr -d '\r\n ' | sed -E -e 's|^[a-zA-Z]+://||' -e 's|[/?#].*||' -e 's|:[0-9]+$||')
    [ -n "$w" ] && targets="$w $targets"
  fi

  for host in $targets; do
    [ -z "$host" ] && continue
    local ping_out rtt
    ping_out="$(ping -c 1 -W 2 "$host" 2>/dev/null | tail -n 1)"
    case "$ping_out" in
      *rtt*|*round-trip*|*min/avg/max*)
        rtt="$(echo "$ping_out" | awk -F'/' '{print $5}' | cut -d'.' -f1)"
        if [ -n "$rtt" ]; then
          printf '%-24s %s ms\n' "$host" "$rtt"
        else
          printf '%-24s online\n' "$host"
        fi
        ;;
      *)
        printf '%-24s timeout ❌\n' "$host"
        ;;
    esac
  done
}

# Android 13+ BPF tether offload detachment
# Strips schedcls_tether_* from ingress queues so forwarded hotspot traffic
# is evaluated by iptables PREROUTING/FORWARD rather than bypassed by BPF.
# Optional mode="tc_only" skips the expensive ART `settings` IPC on periodic ticks.
bpf_tether_offload_detach() {
  local mode="${1:-boot}"
  if [ "$mode" != "tc_only" ]; then
    if [ "$(settings get global tether_offload_disabled 2>/dev/null)" != "1" ]; then
      settings put global tether_offload_disabled 1 2>/dev/null
      device_config put tethering override_bpf_offload false 2>/dev/null
    fi
  fi

  local tc_bin="" tc_busybox=0
  for b in /system/bin/tc /system/xbin/tc /data/adb/ap/bin/tc /data/adb/ksu/bin/tc; do
    if [ -x "$b" ]; then
      tc_bin="$b"
      break
    fi
  done
  if [ -z "$tc_bin" ] && command -v tc >/dev/null 2>&1; then
    tc_bin="tc"
  elif [ -z "$tc_bin" ] && [ -x /data/adb/magisk/busybox ] && /data/adb/magisk/busybox tc --help >/dev/null 2>&1; then
    tc_bin="/data/adb/magisk/busybox"
    tc_busybox=1
  fi

  [ -n "$tc_bin" ] || return 0

  for path_if in /sys/class/net/*; do
    [ -d "$path_if" ] || continue
    local d="${path_if##*/}"
    case "$d" in
      lo|dummy*|ifb*|tun*|ip_vti*|sit*) continue ;;
    esac
    local state=""
    read -r state < "$path_if/operstate" 2>/dev/null || true
    case "$state" in
      down) continue ;;
    esac
    local out
    if [ "$tc_busybox" = "1" ]; then
      out="$("$tc_bin" tc filter show dev "$d" ingress 2>/dev/null)"
    else
      out="$("$tc_bin" filter show dev "$d" ingress 2>/dev/null)"
    fi
    case "$out" in
      *schedcls_tether_*)
        for spec in $(printf '%s\n' "$out" | awk '/schedcls_tether_/ {
            p = ""; r = ""
            for (i = 1; i < NF; i++) { if ($i == "protocol") p = $(i+1); if ($i == "pref") r = $(i+1) }
            if (p != "" && r != "") print p ":" r }' 2>/dev/null | sort -u); do
          if [ "$tc_busybox" = "1" ]; then
            "$tc_bin" tc filter del dev "$d" ingress protocol "${spec%%:*}" pref "${spec#*:}" 2>/dev/null
          else
            "$tc_bin" filter del dev "$d" ingress protocol "${spec%%:*}" pref "${spec#*:}" 2>/dev/null
          fi
        done
        ;;
    esac
  done
}

write_sysctl_proc() {
  local p="/proc/sys/$1"
  local val="$2"
  if [ -w "$p" ]; then
    printf '%s\n' "$val" > "$p" 2>/dev/null && return 0
  fi
  return 1
}

# System network tweaks for low-latency Telegram MTProto and hotspot routing
apply_network_tweaks() {
  # Allow REDIRECT to localhost from incoming tether interfaces
  write_sysctl_proc net/ipv4/conf/all/route_localnet 1 || true
  write_sysctl_proc net/ipv4/conf/default/route_localnet 1 || true

  # Loopback routing & local delivery: accept local packets and loose rp_filter
  write_sysctl_proc net/ipv4/conf/lo/rp_filter 2 || true
  write_sysctl_proc net/ipv4/conf/lo/accept_local 1 || true

  # Disable TCP autocorking to prevent 20-40ms latency spikes for MTProto message packets
  write_sysctl_proc net/ipv4/tcp_autocorking 0 || true

  # Enable PLPMTUD (RFC 4821) to prevent PMTU blackholes on cellular networks and hotspots
  write_sysctl_proc net/ipv4/tcp_mtu_probing 1 || true

  # Prevent cwnd collapse to 1 MSS during chat idle periods (eliminates 50-200ms latency spike)
  write_sysctl_proc net/ipv4/tcp_slow_start_after_idle 0 || true

  # Socket queue & buffer scaling for media bursts
  write_sysctl_proc net/core/somaxconn 4096 || true
  write_sysctl_proc net/ipv4/tcp_max_syn_backlog 4096 || true
  write_sysctl_proc net/core/netdev_max_backlog 4096 || true
  write_sysctl_proc net/core/rmem_default 262144 || true
  write_sysctl_proc net/core/wmem_default 262144 || true
  write_sysctl_proc net/core/rmem_max 4194304 || true
  write_sysctl_proc net/core/wmem_max 4194304 || true
  write_sysctl_proc net/core/optmem_max 65536 || true
  write_sysctl_proc net/ipv4/ip_local_port_range "10240 65535" || true
  write_sysctl_proc net/netfilter/nf_conntrack_tcp_be_liberal 0 || true

  # Smart queue discipline selection: prefer fq_codel, fallback to fq or codel
  for q in fq_codel fq codel; do
    if write_sysctl_proc net/core/default_qdisc "$q"; then
      break
    fi
  done

  # Congestion control selection: prefer bbr if available in kernel
  local cc_avail=""
  if read -r cc_avail < /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    case " $cc_avail " in
      *" bbr "*) write_sysctl_proc net/ipv4/tcp_congestion_control bbr || true ;;
    esac
  fi
}

# Targeted conntrack flush: flush flows only for Telegram destination CIDRs
targeted_conntrack_flush() {
  local ct=""
  for b in /system/bin/conntrack /data/adb/ap/bin/conntrack /data/adb/ksu/bin/conntrack /data/adb/magisk/conntrack; do
    if [ -x "$b" ]; then
      ct="$b"
      break
    fi
  done
  [ -z "$ct" ] && command -v conntrack >/dev/null 2>&1 && ct="conntrack"
  [ -n "$ct" ] || return 0

  for cidr in 149.154.160.0/20 91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 \
              91.108.20.0/22 91.108.56.0/22 95.161.64.0/20 185.76.151.0/24 91.105.192.0/23 \
              172.121.110.0/24 142.252.58.0/24; do
    "$ct" -D -p tcp --orig-dst "$cidr" >/dev/null 2>&1 || true
  done
}

# Log size limiter to protect device flash storage from excessive wear
rotate_log_file() {
  local f="$1"
  [ -s "$f" ] || return 0
  local sz
  sz="$(wc -c < "$f" 2>/dev/null || echo 0)"
  # 512 KB = 524288 bytes
  if [ "$sz" -gt 524288 ]; then
    local tmp="$f.tmp.$$"
    if tail -n 1000 "$f" > "$tmp" 2>/dev/null; then
      cp -f "$tmp" "$f" 2>/dev/null || :
    fi
    rm -f "$tmp" 2>/dev/null
  fi
}

rotate_all_logs() {
  # tgws.log is rotated atomically in-process by the Go daemon; only trim shell logs here.
  rotate_log_file "$SUPERVISOR_LOG"
  rotate_log_file "$DAEMON_LOG"
  rotate_log_file "$WATCHDOG_LOG"
}

# Restore cellular network profile from $TELEWEB_DIR/rat_back if present
restore_rat_from_backup() {
  local rb="$TELEWEB_DIR/rat_back"
  [ -f "$rb" ] || return 0
  if [ ! -f "/system/bin/cmd" ] && ! command -v cmd >/dev/null 2>&1; then
    return 1
  fi
  local slot orig_types
  slot="$(sed -n '1p' "$rb" 2>/dev/null | tr -d '\r\n ')"
  orig_types="$(sed -n '2p' "$rb" 2>/dev/null | tr -d '\r\n')"
  [ -n "$slot" ] || slot="0"
  if [ -z "$orig_types" ]; then
    rm -f "$rb"
    return 0
  fi
  local count=0 cur
  while [ "$count" -lt 6 ]; do
    cmd phone set-allowed-network-types-for-users -s "$slot" "$orig_types" >/dev/null 2>&1
    cur="$(cmd phone get-allowed-network-types-for-users -s "$slot" 2>/dev/null)"
    if [ "$cur" = "$orig_types" ]; then
      rm -f "$rb"
      return 0
    fi
    count=$((count + 1))
    sleep 2
  done
  return 1
}

_teleweb_rat_cleanup() {
  restore_rat_from_backup >/dev/null 2>&1 || true
  rm -rf "$TELEWEB_DIR/rat.lock" 2>/dev/null || true
}

# Cellular external IP renewal via transient RAT toggle (LTE/5G -> GSM/2G -> LTE/5G).
# Drops PDP context at the cell tower and acquires a new carrier IP without disabling Wi-Fi hotspot.
mobile_net_renew() {
  if [ ! -f "/system/bin/cmd" ] && ! command -v cmd >/dev/null 2>&1; then
    echo "[!] Ошибка: утилита 'cmd' не найдена (поддерживается только на Android)"
    return 1
  fi

  local rb="$TELEWEB_DIR/rat_back"
  local lock="$TELEWEB_DIR/rat.lock"
  mkdir -p "$TELEWEB_DIR" 2>/dev/null

  # Clean stale lock left behind if a previous invocation died or left an empty lock
  if [ -d "$lock" ]; then
    local lpid
    lpid="$(cat "$lock/pid" 2>/dev/null | tr -d '\r\n ')"
    if [ -z "$lpid" ] || [ ! -d "/proc/$lpid" ]; then
      rm -rf "$lock" 2>/dev/null || true
    fi
  fi

  if ! mkdir "$lock" 2>/dev/null; then
    echo "[!] Операция обновления IP уже выполняется другим процессом."
    return 1
  fi
  echo $$ > "$lock/pid"

  # Run inside a subshell so EXIT/INT/TERM trap stays scoped and never overwrites caller traps.
  (
    trap '_teleweb_rat_cleanup' EXIT INT TERM

    # Determine active data sub-id / slot
    local sub=""
    sub="$(dumpsys connectivity 2>/dev/null | grep -E "SubscriptionIds: " | head -n 1 | sed -n 's/.*SubscriptionIds: {\([0-9][0-9]*\)}.*/\1/p')"
    if [ -z "$sub" ]; then
      sub="$(settings get global multi_sim_data_call 2>/dev/null | tr -d '\r\n ')"
    fi
    case "$sub" in
      ""|null|*[!0-9]*) sub="" ;;
    esac
    local sims
    sims="$(content query --uri content://telephony/siminfo --projection _id:sim_id 2>/dev/null)"
    local slot=""
    if [ -n "$sub" ]; then
      slot="$(echo "$sims" | sed -n "s/.*[ ]_id=$sub, sim_id=\([0-9][0-9]*\).*/\1/p" | head -n 1)"
    fi
    if [ -z "$slot" ]; then
      slot="0"
    fi

    echo "Определение параметров мобильной сети (SIM slot $slot)..."
    local orig_types
    orig_types="$(cmd phone get-allowed-network-types-for-users -s "$slot" 2>/dev/null)"
    if [ -z "$orig_types" ]; then
      echo "[!] Не удалось получить текущий профиль сети для SIM $slot."
      exit 1
    fi

    echo "Текущий профиль сети: $orig_types"
    echo "$slot" > "$rb"
    echo "$orig_types" >> "$rb"

    echo "Временное переключение на 2G/GSM для сброса сотовой сессии..."
    cmd phone set-allowed-network-types-for-users -s "$slot" 32768 >/dev/null 2>&1 || \
      cmd phone set-allowed-network-types-for-users -s "$slot" "GSM|GPRS|EDGE" >/dev/null 2>&1

    sleep 3

    echo "Восстановление исходного скоростного профиля сети (LTE/5G)..."
    if restore_rat_from_backup; then
      echo "Профиль сети успешно восстановлен! Новый IP получен от базовой станции."
      targeted_conntrack_flush
      exit 0
    else
      echo "[!] Внимание: не удалось автоматически подтвердить возврат профиля сети."
      exit 1
    fi
  )
  local rc=$?
  rm -rf "$lock" 2>/dev/null || true
  return "$rc"
}

# Android Private DNS (DoT) configuration management
get_private_dns_mode() {
  settings get global private_dns_mode 2>/dev/null || echo "off"
}

get_private_dns_specifier() {
  settings get global private_dns_specifier 2>/dev/null || echo ""
}

apply_private_dns() {
  local mode="$1"
  local specifier="$2"
  case "$mode" in
    off|opportunistic)
      settings put global private_dns_mode "$mode" 2>/dev/null
      ;;
    hostname)
      if [ -n "$specifier" ]; then
        settings put global private_dns_specifier "$specifier" 2>/dev/null
        settings put global private_dns_mode "hostname" 2>/dev/null
      fi
      ;;
    *)
      return 1
      ;;
  esac
}


