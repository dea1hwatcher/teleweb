async function testCFEndpoint(type) {
  const input = type === 'worker' ? $('inputCustomWorker') : $('inputCustomDomain');
  const resEl = type === 'worker' ? $('probeResultWorker') : $('probeResultDomain');
  const btn = type === 'worker' ? $('btnTestWorker') : $('btnTestDomain');
  if (!input || !resEl) return;
  const target = input.value.trim();
  resEl.className = "field-support show";
  resEl.innerHTML = '<span style="color:var(--md-sys-color-on-surface-variant);">Проверка соединения…</span>';
  if (btn) btn.disabled = true;
  try {
    const d = await api('cftest', { target, probeMTProto: true });
    if (d && d.reachable && d.mtproto_ok === false) {
      resEl.textContent = `WSS доступен за ${d.latency_ms} мс. Ошибка MTProto — ${d.error || "нет ответа"}`;
    } else if (d && (d.reachable || d.ok)) {
      const popInfo = d.pop ? ` · PoP: ${escapeHTML(d.pop)}` : '';
      resEl.innerHTML = `<span style="color:var(--status-ok, #6dd58c);font-weight:500;">✓ WSS (${d.latency_ms} мс${popInfo})${d.mtproto_ok ? " · MTProto DC2 " + Number(d.mtproto_ms) + " мс" : ""}</span>`;
    } else {
      const err = (d && d.error) ? d.error : 'соединение не удалось';
      resEl.innerHTML = `<span style="color:var(--status-bad, #ffb4ab);font-weight:500;">✗ Недоступен (${escapeHTML(err)})</span>`;
    }
  } catch (e) {
    resEl.innerHTML = `<span style="color:var(--status-bad, #ffb4ab);font-weight:500;">✗ Ошибка: ${escapeHTML(e.message || String(e))}</span>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runDiagnostics() {
  const list = $('diagnosticsList');
  const btn = $('btnRunDiagnostics');
  const prog = $('diag-progress');
  if (!list) return;
  if (btn) btn.disabled = true;
  if (prog) prog.classList.add('active');
  list.innerHTML = `
    <div class="list-item diag-item">
      <span class="li-text">Выполняется комплексная диагностика…</span>
    </div>
  `;
  try {
    const s = await api('status');
    state = s;
    render();

    const items = [];

    // 1. Service process status
    if (s.running) {
      items.push({ ok: true, text: `Служба активна (порт ${s.port || 17841}, память ${formatBytes(s.memNowBytes || 0)})` });
    } else if (s.enabled) {
      items.push({ ok: false, text: 'Служба включена в конфигурации, но процесс не запущен' });
    } else {
      items.push({ warn: true, text: 'Служба отключена пользователем' });
    }

    // 2. Interception / Redirector status
    if (s.redirector) {
      items.push({ ok: true, text: 'Сетевой перехват: драйвер WinDivert активен' });
    } else if (s.running && s.isAndroid) {
      try {
        const rules = await api('ruleHealth');
        items.push({ ok: rules.ipv4, text: rules.ipv4 ? 'Перехват IPv4 подтверждён' : 'Правила перехвата IPv4 не подтверждены' });
        items.push(rules.ipv6 ? { ok: true, text: 'Перехват IPv6 подтверждён' }
          : { warn: true, text: 'Перехват IPv6 не подтверждён. Возможен переход на IPv4' });
      } catch {
        items.push({ warn: true, text: 'Не удалось проверить правила перехвата' });
      }
    } else if (s.running) {
      items.push({ warn: true, text: 'Прокси слушает локально (перехват WinDivert неактивен)' });
    } else {
      items.push({ warn: true, text: 'Сетевой перехват: остановлен' });
    }

    // 3. DNS / DoH
    if (s.dohEnabled) {
      items.push({ ok: true, text: 'DNS: Безопасный DoH (DNS over HTTPS) включен' });
    } else {
      items.push({ warn: true, text: 'DNS: DoH отключен (используется системный DNS)' });
    }

    // 4. Cloudflare Edge probe
    try {
      const cfRes = await api('cftest', { probeMTProto: true });
      if (cfRes && (cfRes.reachable || cfRes.ok)) {
        const pop = cfRes.pop ? ` · PoP: ${cfRes.pop}` : '';
        items.push({ ok: true, text: `WSS доступен (${cfRes.latency_ms} мс${pop})` });
        if (typeof cfRes.mtproto_ok === "boolean") {
          items.push({ ok: cfRes.mtproto_ok, text: cfRes.mtproto_ok
            ? `MTProto DC2 · resPQ за ${cfRes.mtproto_ms} мс`
            : `MTProto DC2 · ${cfRes.error || "нет ответа"}` });
        }
      } else {
        items.push({ ok: false, text: `Cloudflare Edge: сбой проверки (${cfRes.error || 'таймаут'})` });
      }
    } catch (cfErr) {
      items.push({ ok: false, text: `Cloudflare Edge: ошибка запроса (${cfErr.message})` });
    }

    // 5. WSS Pool
    if (s.poolSize > 0) {
      items.push({ ok: true, text: `Пул сокетов WSS: размер ${s.poolSize} на DC (готово ${s.poolIdle || 0}, попаданий ${s.poolHits || 0})` });
    } else {
      items.push({ warn: true, text: 'Пул сокетов WSS: отключен (прямые подключения)' });
    }

    if (s.isAndroid && s.stealth) {
      const st = s.stealth;
      const modeLabel = `Режим ${st.modeCode} (${st.modeName || 'Default'})`;
      const extra = [];
      if (st.rootManager) extra.push(st.rootManager);
      if (st.susfsVersion) extra.push(`SuSFS ${st.susfsVersion}`);
      if (st.zygiskHandlers && st.zygiskHandlers.length) extra.push(st.zygiskHandlers.join(', '));
      const detail = extra.length ? ` · ${extra.join(' · ')}` : '';
      if (st.active) {
        items.push({ ok: true, text: `Скрытие модуля (Stealth): ${modeLabel}${detail} · module.prop защищён` });
      } else if (st.override === 'off') {
        items.push({ warn: true, text: `Скрытие модуля: отключено пользователем (доступен Режим ${st.detectedModeCode}${detail})` });
      } else if (st.modeCode > 0) {
        items.push({ ok: true, text: `Скрытие модуля: ${modeLabel}${detail} (без SuSFS)` });
      } else {
        items.push({ warn: true, text: `Скрытие модуля: ${modeLabel} — SuSFS не обнаружен` });
      }
    }

    // 6. Non-MTProto transparent filter
    if (s.nonMTProto > 0) {
      items.push({ ok: true, text: `Фильтрация: отклонено не-MTProto потоков: ${s.nonMTProto} (HTTP/TLS зонды)` });
    }

    // Render diagnostic items
    list.innerHTML = items.map(item => {
      let markCls = 'ok';
      let markSym = '✓';
      let itemCls = 'list-item diag-item';
      let stateLabel = 'Успешно: ';
      if (item.ok === false) {
        markCls = 'bad';
        markSym = '✗';
        itemCls = 'list-item diag-item fail';
        stateLabel = 'Ошибка: ';
      } else if (item.warn) {
        markCls = 'warn';
        markSym = '!';
        itemCls = 'list-item diag-item warn';
        stateLabel = 'Предупреждение: ';
      }
      return `
        <div class="${itemCls}">
          <span class="diag-mark ${markCls}" aria-hidden="true">${markSym}</span>
          <span class="li-text">${escapeHTML(item.text)}</span>
          <span class="sr-sprite">${stateLabel}</span>
        </div>
      `;
    }).join('');

  } catch (err) {
    list.innerHTML = `
      <div class="list-item diag-item fail">
        <span class="diag-mark bad" aria-hidden="true">✗</span>
        <span class="li-text">Ошибка опроса API: ${escapeHTML(err.message || String(err))}</span>
      </div>
    `;
  } finally {
    if (prog) prog.classList.remove('active');
    if (btn) btn.disabled = false;
  }
}
