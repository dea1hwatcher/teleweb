// Log Action: Copy
$("btn-copy-logs").addEventListener("click", async () => {
  haptic(10);
  const text = $("logView").textContent || "";
  if (!text || text === "Loading logs…" || text === "Log is empty" || text === "Загрузка журнала…" || text === "Журнал пуст") {
    toast("Журнал пуст");
    return;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    toast("Журнал скопирован в буфер");
  } catch (e) {
    toast("Не удалось скопировать");
  }
});

// Log Action: Export (nfqws2-android architecture with Android bridge + web fallback)
async function exportLogs() {
  haptic(10);
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const filename = `teleweb-logs-${stamp}.txt`;

  if (hasBridge()) {
    toast("Экспорт журналов…");
    try {
      const shCmd = `TF="/sdcard/Download/${filename}"; mkdir -p /sdcard/Download 2>/dev/null; { echo "=========================================="; echo "TeleWEB System Logs Export"; echo "Date: $(date)"; echo "=========================================="; echo; echo "--- DAEMON STATUS ---"; /data/adb/modules/teleweb/bin/tgws status 2>&1; echo; for f in /data/adb/teleweb/*.log; do if [ -f "$f" ]; then echo "=========================================="; echo "LOG FILE: $f"; echo "=========================================="; tail -n 1000 "$f"; echo; fi; done; echo "--- LOGCAT HINTS (last 100) ---"; logcat -b all -d -t 500 2>/dev/null | grep -iE "tgws|teleweb|lmkd|lowmemorykiller|oom" | tail -n 100 || true; } | sed -E 's/127\\.0\\.0\\.1/__TELEWEB_LO__/g; s/([0-9]{1,3}\\.[0-9]{1,3})\\.[0-9]{1,3}\\.[0-9]{1,3}/\\1.***.***/g; s/__TELEWEB_LO__/127.0.0.1/g' > "$TF" 2>&1; chmod 600 "$TF" 2>/dev/null; am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d "file://$TF" >/dev/null 2>&1; echo "$TF"`;
      await kexec(shCmd);
      toast("Журналы сохранены в Download");
      try {
        await kexec(`am start -a android.intent.action.SEND --user 0 -t "text/plain" --eu android.intent.extra.STREAM "file:///sdcard/Download/${filename}" --es android.intent.extra.SUBJECT "${filename}" 2>/dev/null`);
      } catch (_) {}
      return;
    } catch (e) {
      console.warn("Bridge export failed, trying web fallback:", e);
    }
  }

  // Web Browser Fallback: request redacted diagnostics bundle with status + log tail
  let text = "";
  try {
    const diag = await api("exportDiagnostics");
    if (diag) {
      const header = [
        "==========================================",
        "TeleWEB Diagnostics Export",
        "Date: " + new Date().toISOString(),
        "Platform: " + (diag.platform || "unknown") + " (" + (diag.version || "unknown") + ")",
        "Uptime: " + (diag.uptime || "0s"),
        "==========================================",
        "",
        "--- STATUS ---",
        JSON.stringify(diag.status || {}, null, 2),
        "",
        "--- LOG TAIL (REDACTED) ---",
        diag.log || ""
      ].join("\n");
      text = header;
    }
  } catch (_) {}
  if (!text) {
    text = $("logView").textContent || "";
  }
  if (!text || text === "Loading logs…" || text === "Log is empty" || text === "Загрузка журнала…" || text === "Журнал пуст") {
    toast("Журнал пуст");
    return;
  }
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });

  if (typeof window !== "undefined" && window.showSaveFilePicker) {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName: filename,
        types: [{ description: "Текстовый лог", accept: { "text/plain": [".txt"] } }]
      });
      const writable = await handle.createWritable();
      await writable.write(blob);
      await writable.close();
      toast("Файл сохранён");
      return;
    } catch (e) {
      if (e && e.name === "AbortError") return;
    }
  }

  if (typeof navigator !== "undefined" && navigator.canShare && typeof File !== "undefined") {
    try {
      const file = new File([blob], filename, { type: "text/plain" });
      if (navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title: filename });
        toast("Экспорт завершён");
        return;
      }
    } catch (e) {
      if (e && e.name === "AbortError") return;
    }
  }

  try {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 2000);
    toast("Файл скачан");
  } catch (_) {
    toast("Ошибка экспорта");
  }
}
$("btn-export-logs").addEventListener("click", exportLogs);

// Log Action: Clear (uses unified backend clearlogs so logFile handle is closed safely)
async function clearLogs() {
  if (busy) return;
  haptic(15);
  busy = true;
  try {
    await api("clearlogs");
    if (state) state.log = "";
    lastLogRendered = "Журнал пуст";
    $("logView").textContent = "Журнал пуст";
    toast("Журналы очищены");
  } catch (e) {
    toast("Ошибка очистки: " + (e.message || e));
  } finally {
    busy = false;
  }
}
$("btn-clear-logs").addEventListener("click", clearLogs);
