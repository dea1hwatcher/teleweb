#!/system/bin/sh
# TeleWEB - Transparent WSS proxy for Telegram
# Late-start service launcher and watchdog supervisor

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

. "$MODDIR/lib.sh"

stop_module_runtime() {
  [ -x "$MODDIR/bin/tgws" ] && "$MODDIR/bin/tgws" stop >>"$SUPERVISOR_LOG" 2>&1 || true
}

if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  stop_module_runtime
  update_description stopped
  exit 0
fi

umask 077
mkdir -p "$TELEWEB_DIR" 2>/dev/null
chmod 700 "$TELEWEB_DIR" 2>/dev/null
export TELEWEB_MOD="$MODDIR"
# No GOMEMLIMIT here on purpose. A hard heap ceiling drove the collector into a
# death spiral on media bursts (the ~220% CPU incident on Realme), and the Go
# runtime honours this variable even though the code no longer sets it - so
# exporting it here would silently re-enable the regression the code fix removed.

chmod 0755 "$MODDIR/bin/tgws" 2>/dev/null

# 1. Reset stale boot state if kernel rebooted
reset_stale_boot_state

# 2. Acquire atomic supervisor lock
if ! acquire_supervisor_lock; then
  log_msg "INFO" "Супервизор уже запущен или заблокирован другим процессом. Выход."
  exit 0
fi
trap 'release_supervisor_lock' EXIT INT TERM

# Apply SuSFS kernel hiding and SELinux context hardening
apply_susfs_hiding "$MODDIR"

# 3. Wait for Android boot completion and Package Manager availability
wait_for_boot

# Restore interrupted RAT profile once telephony services are up
restore_rat_from_backup >/dev/null 2>&1 || true

# Check again for disable/remove after boot wait
if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
  stop_module_runtime
  update_description stopped
  release_supervisor_lock
  exit 0
fi

# 4. Boot TeleWEB service (iptables redirection + daemon + watchdog)
log_msg "INFO" "Первичный запуск службы TeleWEB (boot)..."
if is_module_enabled; then
  apply_network_tweaks
  bpf_tether_offload_detach
  targeted_conntrack_flush
  if "$MODDIR/bin/tgws" boot >>"$SUPERVISOR_LOG" 2>&1; then
    if is_module_enabled; then
      update_description running
      notify_user "TeleWEB" "Служба активна: WSS · DC1-DC5"
    else
      update_description stopped
    fi
  else
    update_description error
    notify_user "TeleWEB" "Ошибка запуска службы! Проверьте логи."
  fi
else
  stop_module_runtime
  update_description stopped
fi
apply_susfs_hiding "$MODDIR"

# 5. Supervisor loop with battery-saving backoff upon recurring failures
FAILS=0
INTERVAL=60

while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
  sleep "$INTERVAL"
  [ -f "$MODDIR/disable" ] && break
  [ -f "$MODDIR/remove" ] && break

  if "$MODDIR/bin/tgws" ensure >>"$SUPERVISOR_LOG" 2>&1; then
    if is_module_enabled; then
      bpf_tether_offload_detach
      if [ "$FAILS" -gt 0 ]; then
        log_msg "INFO" "Служба TeleWEB восстановилась после сбоев. Возврат к стандартному интервалу проверок (60c)."
        notify_user "TeleWEB" "Служба успешно восстановилась после сбоев"
        update_description running
      fi
    else
      update_description stopped
    fi
    rotate_all_logs
    FAILS=0
    INTERVAL=60
  else
    FAILS=$((FAILS + 1))
    log_msg "WARN" "Ошибка runtime ensure (сбой #$FAILS)"
    update_description error

    if [ "$FAILS" -ge 5 ]; then
      if [ "$INTERVAL" -ne 300 ]; then
        log_msg "ERROR" "Превышен лимит сбоев ($FAILS попыток подряд). Переход в замедленный режим (раз в 5 минут для экономии батареи)..."
        INTERVAL=300
        notify_user "TeleWEB" "Внимание: повторяющиеся сбои ($FAILS подряд)"
      fi
    else
      INTERVAL=60
    fi
  fi
done

stop_module_runtime
update_description stopped
release_supervisor_lock
