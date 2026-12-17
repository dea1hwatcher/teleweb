### Изменения в v0.4.0:

- **Смена сети.** При переходе между Wi-Fi и мобильной сетью TeleWEB отслеживает смену исходящего адреса и восстановление маршрута. Демон заново подбирает пути подключения, сохраняя рабочие сессии и ограничения серверов на повторные запросы.
- **Загрузка медиа.** При выборе маршрута для медиа теперь учитывается измеренная скорость передачи. Оценка скорости не влияет на маршруты чатов. Исправлены ошибки повторного использования буферов MTProto и пополнения пула WebSocket.
- **Две экспериментальные настройки.** В разделе «Маршрутизация» можно включить очередь из 3–5 активных медиасессий (`media_queue`) и дополнительную попытку прямого подключения WSS через DNS (`media_direct_dns`). Обе настройки по умолчанию выключены. При включении второй настройки DNS-резолвер получает имя узла Telegram.
- **Диагностика.** WebUI показывает проверку WSS отдельно от ответа Telegram `resPQ`. В `tgws status` доступны скорость за 5, 15 и 60 секунд, число активных и ожидающих медиасессий, задержка первого ответа и счётчик прерванных передач.
- **Подключение.** Добавлены резервные IP-адреса и параллельные попытки TCP при задержке соединения. Для CDN203 появился запасной порт 80. Уточнена диагностика закрытия соединений Worker с кодами 1003 и 1011.
- **Android и Linux.** Ускорены установка и проверка правил перенаправления трафика. Сокращено число повторных записей на накопитель. Настройки сохраняются атомарно.
- **Windows.** WinDivert обрабатывает пакеты группами. Улучшено восстановление после ошибок запуска драйвера и обновление состояния службы при старте.
- **Тесты.** Добавлены регрессионные проверки смены сети, медиасессий и пула подключений. В CI проверяются открытие WebSocket и двусторонняя передача двоичных данных через Worker.

### Изменения в v0.3.1:

- **Потоковая передача WebSocket-медиа и защита от ложных обрывов (`src/relay_ws.go`, `src/relay_ws_test.go`)**:
  - Реализована потоковая выдача входящих медиа-фреймов (`readMediaStreamChunk`) чанками до 16 KiB без ожидания флага `FIN` с поддержкой interleaved control-фреймов (`Ping`/`Pong`/`Close`), инкрементальным демаскированием и сохранением перехвата `-444 Invalid DC` и проброса `-404 KEY_NOT_FOUND`.
  - Прогресс watchdog-таймаута медиа обновляется по живому поступлению входящих чанков (`lastDownNs`), предотвращая преждевременные разрывы при активной потоковой загрузке.
- **Изоляция dial-квот и балансировка свободных доменов (`src/dial_cf.go`, `src/route_health.go`)**:
  - Для фореграунд-медиа выделена отдельная квота `mediaCFDialSem` (4 слота из 8 через `acquireCFDialSlotForScope`), сохраняющая не менее 2 свободных слотов для срочных подключений чатов при массовой загрузке медиа.
  - Добавлен трекинг активных медиа-рукопожатий (`trackMediaFrontDial`) и приоритет свободных доменов в `frontCandidatesForRaceForScope` только для медиа-потоков.
- **Защита от устаревших гонок при пробуждении и смене конфигурации (`src/route_health.go`, `src/ws_pool.go`, `src/doh.go`, `src/dial_cf.go`, `src/config.go`, `src/outbound.go`)**:
  - Введено атомарное поколение сети `networkEpoch`, инкрементируемое при `resetTransientStateOnWake`, сбросах пула и смене прокси, домена или воркера.
  - Гонки `resolveDoHRace`, `WsPool.Refill`, `raceCandidates`, `dialTelegramWS`, `dialCFHostForScope` и `dialCFWorkerForScope` с устаревшей эпохой отбрасывают результаты без загрязнения кэшей DNS/маршрутов, backoff-счётчиков и пула соединений.
- **Обновление Android WebUI и тестовой изоляции (`webroot/`, `src/*_test.go`)**:
  - Обновлён макет вкладки маршрутизации Android WebUI: плитки быстрых профилей, адаптивные заголовки карточки RTT, компактные строки настроек и карточка трафика со split-баром.
  - Тесты `src/*_test.go` переведены с `Setenv("TELEWEB_DIR")` на `setBaseDir(t.TempDir())` с изоляцией глобального состояния и проверкой под `-race`.

### Изменения в v0.3.0:

- **Исправление загрузки медиа при ответе `-404` (`src/relay_ws.go`, `src/relay_ws_test.go`)**:
  - Убрано подавление MTProto-ошибки `-404 (KEY_NOT_FOUND)` в `pipeWSTunnel`: ответ `-404` передаётся клиенту (`tgnet` / `tdesktop`), чтобы клиент корректно сбрасывал и пересогласовывал истёкшие временные ключи (`HandshakeTypeMediaTemp` / `HandshakeTypeTemp`) вместо бесконечного цикла повторов с невалидным ключом (при сохранении перехвата `-444 Invalid DC` и ремаппинга `siblingDC`).
  - Добавлен флаг `sawKeyNotFound`, исключающий ложную пенализацию и cooldown здоровых Cloudflare-фронтов при закрытии сокета вслед за `-404`.
- **Устойчивость сетевого ядра, DNS/DoH и пула соединений (`src/dial_cf.go`, `src/cf_h2.go`, `src/doh.go`, `src/mtproto.go`, `src/route_health.go`, `src/ws_pool.go`)**:
  - Добавлена фильтрация bogon DNS-ответов и резервный фоллбэк на Cloudflare Anycast (`cfAnycastFallbackAddrs`), ограничены таймауты и отсечение зависших попыток при DoH-сбоях.
  - Усилены `dialH2Edge` / `dialH2TLS`, раздельный скоринг доменов (`computeDomainRank`), обработка `extractWinningCFHost`, ротация `WsPool` и проверка `resolveInitDCTarget`.
- **Надёжность Android-рантайма, файрвола и Windows-редиректора (`src/firewall_iptables.go`, `src/android_apps.go`, `src/service_runtime.go`, `src/config.go`, `src/redirect_windows.go`, `src/sys_windows.go`, `src/desktop.go`)**:
  - Улучшены контроль правил `PREROUTING`/IPv6 в watchdog, блокировки, проверка границ парсинга AXML и кэширование/предвалидация конфигурации и API.
  - В Windows-слое `selfDialPorts` привязаны к адресу и порту назначения (`selfDialEntry`), исправлены выбор общего диапазона NAT-портов IPv4/IPv6 (`chooseNATPortRangeMulti`), сброс linger на сокетах, HICON в трее и остановка редиректора.
- **Android WebUI в стиле Material Design 3 / M3 Expressive (`webroot/`, `tests/webui/test_static.js`)**:
  - WebUI разделён на модульные CSS/JS-файлы (`webroot/css/*.css`, `webroot/js/*.js`) с адаптивной навигацией (Bottom Navigation / Navigation Rail), M3E-прогресс-барами, корректной историей модальных штор, доступностью (`focus-visible`, `visibility: hidden` для закрытых штор, семантические токены) и статическим тестом `test_static.js`.
- **Модульная структура ядра и инлайн-сборка CI (`src/*.go`, `.github/workflows/`, `package_zip.py`, `build_all.ps1`)**:
  - Код и тесты разделены по доменным модулям с изоляцией глобального состояния; сборка бинарников встроена в GitHub Actions, усилены проверки shell/packaging-скриптов.

### Изменения в v0.2.13:

- **Исправление `tls-evasion` при откате `zone_sni` (`src/tls_evasion.go`, `src/main.go`, `src/main_test.go`)**:
  - Исправлен рассинхрон ключа эскалации DPI после отката `apexSNIFallbackError` (ошибка SAN/`421`/`403` на apex-SNI): `tlsHandshakeError.Host` сохраняет фактический wire-SNI, благодаря чему `handleTLSHandshakeFailure` эскалирует именно полный хост (`kwsN.*`), а не устаревший базовый домен, и `touchTLSEvasionHost` обновляет TTL активного `hostKey`.
  - В `dialEdgeWSAttempts` откат apex-SNI переведён на отдельный счётчик `maxApexSNIFallbacks = 2`, чтобы он не расходовал бюджет 3-ступенчатой эскалации `maxTLSEvasionEscalations` (`mid-sni` -> `sub-header` -> `pre-sni-pad`).
  - Добавлен регрессионный тест `TestDialEdgeWSAttempts_ApexSNIFallbackThenDPIEscalation` (`MidSNIBypassesAfterApexCertFallback` и `PreSNIPadBypassesAfterApexCertFallback`).

### Изменения в v0.2.12:

- **Наблюдаемость `pipeWSTunnel`, перехват шифрованных `-444`/`-404` и устойчивость фронтов (`src/main.go`)**:
  - Добавлено логирование WebSocket `Close` (`op=8`), детекция тихих разрывов клиентом при отсутствии ответа (`down == 0`), расширен порог `noteEarlyRemoteClose` для нулевой/минимальной отдачи (`down <= 64`), а `frontChatResponseDelayNs` снижен с `25s` до `15s`.
  - В `detectMTProtoTransportError` (через общий `newMTProtoServerDecryptStream`) добавлен перехват зашифрованных Obfuscated2 server-to-client ошибок `-444` (с ремапом `siblingDC`) и `-404` для Abridged/Intermediate/PaddedIntermediate.
  - Внедрено двухфазное подтверждение здоровья фронтов: рукопожатие `HTTP 101` (`noteDomainDialRTTForScope`) обновляет RTT без обнуления `failStreak`, а полная реабилитация срабатывает после реальной доставки (`>= 32 B` для чатов, `>= 32 KiB` для медиа).
- **HTTP/2 media bridge и маршрутизация CF-фронтов (`src/cf_h2.go`, `src/main.go`, `src/ws_pool.go`, `webroot/index.html`, `src/gui_native.go`)**:
  - `dialH2Target` переведён на резолвинг через `resolveHostIPv4` + `orderCFEdgeIPs`, а в `tryBridgeH2Media` добавлен circuit breaker (`tryAcquireH2PreflightSlot`: пауза `60s` после 4 транспортных сбоев с half-open пробой).
  - Добавлен флаг `zone_sni` (по умолчанию включён, настройка в API/WebUI/Windows GUI): SNI CF-фронтов отправляет корневой домен зоны с сохранением строгой проверки SAN (`InsecureSkipVerify=false`), полным `Host: kwsN...` и автоматическим откатом при ошибке сертификата/`421`/`403`.
  - В `finishTLSAndUpgrade` добавлен повтор `HTTP 503` WebSocket Upgrade по тому же TLS-сокету (`maxFront503KeepAliveRetries = 3` для keep-alive без `1015`/`1027`), мягкая приоритизация `/16`-префиксов CF (`104.21`/`172.67`), отложенная парковка хоста при переборе IP, `149.154.167.99` в `dcSpecs[2]/[4].candidates` и снижение `wsPoolMaxAge` до `70s`.
- **Тесты (`src/main_test.go`, `src/test_helpers_test.go`)**:
  - Добавлены детерминированные и `-race` тесты на `op=8`, клиентские аборты, шифрованные `-444`/`-404`, H2 DoH/outage, `zone_sni`, `503` keep-alive reuse, `32 KiB` proof и `/16`-сортировку.

### Изменения в v0.2.11:

- **Снятие штрафов за российские PoP Cloudflare и изоляция `chat`/`media` скоринга (`src/main.go`, `src/ws_pool.go`, `src/cf_h2.go`)**:
  - Коды Cloudflare `CF-Ray` PoP (`domainLastPoP`, `lastCFPoP`) переведены в чистую телеметрию без пессимизации: здоровые домены на RU PoP (`DME`, `LED`, `SVO` и т.д.) больше не сбрасываются в `Tier C`, сохраняются в `cfHostCache`/`dcDomainAffinity` и не выбрасываются из `WsPool` и `selectH2MediaHost`.
  - В `domainHealthEntry` введён раздельный скоринг `chat` и `media` с независимыми счётчиками поколений `domainChatRankGen`/`domainMediaRankGen`: сбои и `media relay stall` больше не понижают домены для чат-соединений и не выселяют живые чат-сокеты из `WsPool`.
- **Устойчивость при пробуждении, квота пула и защита чатов (`src/main.go`, `src/doh.go`, `upstream_pvtarget`, `v3rtexx`)**:
  - В `acquireCFDialSlot` добавлена выделенная квота фона `bgCFDialSem` (`2` из `8` слотов `cfDialSem`), чтобы прогрев `WsPool.Refill` не вытеснял живые клиентские диалы.
  - Для не-Worker чат-сессий в `pipeWSTunnel` добавлен консервативный `25s` response-watchdog (`frontChatResponseDelayNs`) и отменяемая пауза `500ms` (`pauseBeforeFailedRouteClose`) при тотальном отказе маршрутов против tight-loop реконнектов клиента.
  - В 5-секундный тикер демона встроен детектор пробуждения после сна / Android Doze (`sleepWakeDetector`, порог дрифта `> 15s`) со сбросом простаивающих сокетов и временных кэшей отказов (`resetTransientStateOnWake`, `clearDoHCache`).
- **Документация и тесты (`AGENTS.md`, `MEMORY.md`, `src/main_test.go`)**:
  - Обновлены `AGENTS.md` (телеметрия PoP в §5.9, добавлен `upstream_pvtarget` в §8) и `MEMORY.md`; добавлены детерминированные и `-race` тесты на все механизмы `v0.2.11`.

### Изменения в v0.2.10:

- **Ранжирование CF-доменов и синхронизация `WsPool` (`src/main.go`, `src/ws_pool.go`)**:
  - Добавлен неблокирующий пер-доменный трекер здоровья и сглаженного RTT (`domainHealth`): в `frontCandidatesForRace` подтверждённые не-RU домены (Тир A) приоритетно занимают слоты перед непроверенными (Тир B) и многократно отказавшими (Тир C), с ротацией внутри здорового Тира A при `cfBalance` и гарантией непустого кандидата.
  - Устаревшие записи `cfHostCache` и `route-cache.json` теперь удаляются при первом истечении `routeCacheTTL` вместо бесконечного перебора; `WsPool.Get` закрывает и отбрасывает простаивающие сокеты на охлаждённых/деградировавших доменах или с устаревшим поколением рейтинга `rankGen` (по идее `upstream_valnesfjord` v2.8.0).
- **Устойчивость TLS-эскалации и разгрузка диалера (`src/main.go`, `src/tls_evasion.go`)**:
  - В `dialEdgeWSAttempts` исправлен цикл обхода IP после эскалации TLS (`mid-sni -> sub-header -> pre-sni-pad`): после провала последнего IP с новым профилем проверяются ранние IP; `cfEdgeIPMarkReachable` перенесён за успешный `connectWS`, а терминальные TLS reset/timeout отмечают проблемные Edge IP в `cfEdgeIPFails`.
  - Увеличен `tlsEvasionHostTTL` (`15m -> 2h`) с продлением TTL при успешном соединении (`touchTLSEvasionHost`).
  - В `dialCFHost` и `dialCFWorker` резолвинг DNS/DoH вынесен до захвата семафора `cfDialSem` (`maxConcurrentCFDials` повышен с `4` до `8`), в `deferCandidates` при `cfPriority` публичные Workers поставлены перед прямыми IP Telegram (с 5-минутным карантином при `HTTP 403`), а `routeHTTPRejection` больше не срабатывает ложно на номера портов вроде `:40306` в сетевых ошибках.
- **MTProto `resPQ`-диагностика и тесты (`src/main.go`, `src/main_test.go`, `src/tls_evasion_test.go`)**:
  - Портирована реальная MTProto-проба `req_pq_multi -> resPQ` (`generateMTProtoRelayInit`, `buildReqPQMulti`, `matchesResPQ`, `probeWSRouteMTProto`), а `runCheckDiagnostic` (`--check`) теперь проверяет до 10 отсортированных доменов и доступных публичных воркеров до подтверждения `resPQ`.
  - Добавлены детерминированные и `-race` тесты на все 6 механизмов и валидацию MTProto `resPQ`.

### Изменения в v0.2.9:

- **HTTP/2 Media Bridge (`src/cf_h2.go`, `src/main.go`)**:
  - В `extractH2MTProtoPayload` и `stripPaddedIntermediate` добавлена корректная обрезка trailing padding для `PaddedIntermediate` (`0xDDDDDDDD`): до `256` байт (`maxPlainPadding`) для незашифрованных пакетов (`auth_key_id == 0`) и `0..15` байт для зашифрованных 16-байтных блоков с проверкой `len % 4 == 0` и потолка `maxWSFrame`.
  - В `mtprotoPacketFramer.nextPacketSize` снят старший флаг Quick ACK (`& 0x7fffffff`) для `0xEEEEEEEE` и `0xDDDDDDDD` без искажения исходных wire-фреймов на WSS-пути, а ошибки фрейминга в `tryBridgeH2Media` сразу закрывают сессию.
- **Устойчивость к нехватке файловых дескрипторов (`src/ws_pool.go`, `src/main.go`, `src/sys_linux.go`, `src/sys_*.go`)**:
  - В `WsPool` добавлен `DiscardIdle()`; при `EMFILE`/`ENFILE` в `handleAcceptError` освобождаются простаивающие сокеты `globalWsPool` и HTTP/2-пула (`resetH2IdleConnections`) без затрагивания активных соединений.
  - На Linux и Android добавлен throttled-мониторинг `/proc/self/fd` (`warnFDPressure`) при заполнении `>= 90%` от soft-лимита `/proc/self/limits`.
- **Cloudflare Worker и тесты (`worker/cloudflare-worker.js`, `src/main_test.go`)**:
  - В `cloudflare-worker.js` сравнение `TELEWEB_TOKEN` переведено на constant-time (`timingSafeEqualString`) с поддержкой `X-Teleweb-Token`, `Authorization: Bearer` и сохранением совместимости с `?token=`.
  - Добавлены модульные тесты `TestExtractH2MTProtoPayload_PaddedIntermediateAndQuickACK`, `TestWsPool_DiscardIdle_AndEMFILE` и `TestShouldWarnFDPressure`.

### Изменения в v0.2.8:

- **Стабильность трафика, DoH RFC 8484, HTTP/2 Media и DPI-эскалация (`src/main.go`, `src/cf_h2.go`, `src/doh.go`, `src/outbound.go`, `src/ws_pool.go`)**:
  - Устранено обрезание кодов Cloudflare (`Error code: 1015` / `1027`) в `cleanHTTPErrorBody` с сохранением корректной классификации rate-limit по инварианту `AGENTS.md` §5.8.
  - В `cf_h2.go` отмены контекста со стороны клиента больше не отправляют здоровые фронты в бан `h2Fails`; упорядоченный приём в `h2ReplySequencer.push` пропускает крупные медиа-ответы (> 4 МиБ) напрямую; завершение горутин `tryBridgeH2Media` синхронизировано через `sync.WaitGroup`.
  - Резолвер DoH (`src/doh.go`) переведён на бинарный стандарт **RFC 8484** (`application/dns-message`) с JSON fallback, таймаутом подключения `800 ms` для своевременного срабатывания `dohBootstrapIPs` и `markDoHOutage`, обёрткой `wrapStdTLSConn` и приоритетным вытеснением просроченных записей кэша.
  - Ключ кулдауна Workers нормализован через `workerHostOnly`; в `dialEdgeWSAttempts` и `candDirect` реализована полная многоступенчатая DPI-эскалация `CircumVolve` (`none -> mid-sni -> sub-header -> pre-sni-pad`); смена `outbound_proxy` теперь сбрасывает и дренирует `globalWsPool`; исправлено определение worker-цели и расчёт задержки в `runCFTestProbe`.
- **Надёжность жизненного цикла, WinDivert, IPv6 и платформ (`src/redirect_windows.go`, `src/sys_windows.go`, `src/gui_native.go`, `src/win32_gui_windows.go`, `src/desktop.go`)**:
  - В `serveOnPort` открытие локального слушателя перенесено до удаления `status.json`, записи `tgws.pid` и запуска фоновых воркеров; устранены гонки `cdn203LogMu` и `learnedDCMu`, атомарна ротация `tgws.log`, пулирован буфер `watchedClientConn`, заменены `time.After` в циклах с отменой контекста.
  - В WinDivert и Linux/Android расширена fail-closed защита IPv6 (`AGENTS.md` §5.6): не-первые фрагменты IPv4/IPv6 к подсетям Telegram отбрасываются (`v6Drop`), правила `ip6tables` добавлены в цепочку `FORWARD`, усилена защита `iptSetup` без `-m owner` и добавлен отсекающий возврат `cleanupRules()` на Windows ARM64.
  - В `sys_windows.go` и Windows GUI добавлены `SIGTERM` / событие мягкого завершения `Local\TeleWEB_Stop_<pid>`, верификация PID образа через `QueryFullProcessImageNameW`, контроль дочернего процесса в `cmdRun()`, фильтрация `enumWindowsCallback` без кросс-процессного `HICON`, кнопка полного перезапуска, селектор `tlsEvasion` в нативном GUI и остановка `watchdog` при выходе из трея.
- **Android-скрипты, упаковка релизов и WebUI (`action.sh`, `lib.sh`, `service.sh`, `customize.sh`, `build_*.ps1`, `webroot/index.html`, `src/webui.go`)**:
  - Исправлены синхронизация `enabled` и статусов stealth в `action.sh`, проверка `is_stealth_enabled` в `apply_susfs_hiding`, copytruncate-ротация только shell-логов без отрыва `tgws.log`, остановка супервизора перед обновлением в `customize.sh`, остановка службы/процесса перед копированием файлов в `desktop/windows/install.ps1`, выставление UNIX `+x` прав в Linux ZIP и освобождение `writer` в `cloudflare-worker.js`.
  - В WebUI и REST API исправлены обновление пустого `#logView` и `#appsList`, блокировка повторных нажатий `saveConfigBtn` / `applyStealthRulesNow`, статусы диагностики перехвата, поведение `#btnPresetTurbo` / `#btnNetRenew`, локальный RTT-замер на десктопе (`#btnTestLatency`) и регистронезависимый `loopbackName` (`LOCALHOST`).
- **Рефакторинг и чистота кода (`AGENTS.md` / `.gitattributes`)**:
  - Восстановлен `.gitattributes` со строгим `eol=lf`, дедуплицированы общие хелперы (`writeFull`, `isSocketResetOrAbortErr`, `isLoopbackHost`, `apiPayload`, `serverListening`, `isPidAlive`), тестовые мутаторы вынесены в `src/test_helpers_test.go`, удалён мёртвый код в Go, shell и `webroot/index.html`.

### Изменения в v0.2.7:

- **L5 TLS-обход DPI и авто-эскалация по методологии CircumVolve (`src/tls_evasion.go`, `src/main.go`, `webroot/index.html`)**:
  - Реализована кросс-платформенная фрагментация первого исходящего `ClientHello` через zero-alloc pass-through обёртку `tlsSplitConn` (`atomic.Bool` отключает перехват сразу после первого handshake-рекорда без накладных расходов на горячий релей WebSocket/HTTP2).
  - Поддержаны 4 профиля обхода: разрез по середине SNI-хостнейма (`mid-sni`), разрез перед расширением SNI (`before-sni`), фрагментация 4-байтового заголовка TLS Handshake до 2 байт с гетерогенной парой версий `0x0301`/`0x0303` (`sub-header`) и `Pre-SNI` RFC 7685 Padding 4096 Б до `SNIExtension` с дедупликацией `0x0015` (`pre-sni-pad`).
  - L5-фрагментация также подключена к `crypto/tls` транспортам (`src/cf_h2.go`, `src/doh.go`) с деградацией `pre-sni-pad -> before-sni` и сохранением строгой проверки сертификатов (`InsecureSkipVerify: false`).
  - Добавлена классификация пост-connect сбросов и таймаутов `classifyTLSHandshakeErr` (включая числовые коды Winsock `10054`/`10053`/`10057` для неанглоязычных локалей Windows) с автоматической эскалацией профиля хоста и однократным ретраем в `dialCFHost`, `dialCFWorker`, прямых кандидатах `dialTelegramWS` и диагностике `runCFTestProbe`.
  - В WebUI (`webroot/index.html`) и REST API (`/api` `tlsEvasion`) добавлен селектор режима обхода (`auto | split | aggressive | off`) и интеграция с пресетом «Анти-блокировка».
- **Умный карантин Cloudflare Workers и ранняя отмена диалов (`Upstream Sync`)**:
  - Парсинг `Retry-After` теперь поддерживает как секунды, так и HTTP-date (RFC 1123); при HTTP `429` квоты Workers карантин ставится на домен до ближайшей полуночи UTC вместо 15-минутного потолка, а в `dialTelegramWS` выполняется перебор здоровых публичных воркеров.
  - Внедрена обёртка `watchedClientConn` для немедленной отмены `dialCtx` при раннем закрытии сокета клиентом Telegram с сохранением уже присланных ранних байт без параллельного чтения.
  - Пополнение `WsPool.Refill` синхронизировано с реальным истечением кулдаунов фронтов и воркеров; мост `cf_h2.go` учитывает `routeHealth`, `dcDomainAffinity` и `isRussianPoP` и логирует итоги H2-сессии; в цикл `Accept()` добавлено троттлинг-предупреждение `EMFILE`/`ENFILE`.
- **Тесты и оффлайн E2E-проверка DPI (`src/tls_evasion_test.go`, `src/e2eclient/main.go`, `desktop/linux/docker-e2e/e2e.sh`)**:
  - Добавлены модульные и `-race` тесты парсера `ClientHello`, разрезания всех TLS-профилей на локальном `crypto/tls` с эфемерным CA, симуляцией `RST`-инжекции DPI и сохранением минимум 1 маршрута в `frontCandidatesForRace`.
  - В `e2eclient dpi-proxy` и Docker `e2e.sh` добавлена двойная валидация против локального симулятора SNI-DPI и системного CA.

### Изменения в v0.2.6:

- **Надёжность медиа-релея и стабильность соединений (`Media Stall & DNS Latency Fix`)**:
  - В `pipeWSTunnel` таймер 15-секундного порога простоя (`mediaStallTimeout`) теперь запускается только после достижения 1 КБ исходящих данных (`mediaMinPendingUp`) и сбрасывается при штатном ответе сервера, устраняя ложные обрывы долгих keep-alive/RPC-соединений и парковку доменов Cloudflare.
  - В `dialTelegramWS` устранён 50 мс синхронный барьер DNS-резолвинга прямых хостов при активном приоритете Cloudflare (`cfPriority`) и наличии статических адресов DC.
  - Таймаут выполнения команды `netRenew` в API расширен с 20 с до 35 с.
- **Устойчивость мобильной сети и Private DNS (`Android RAT & Shell Hardening`)**:
  - Добавлено автовосстановление профиля модема из `$TELEWEB_DIR/rat_back` (`restore_rat_from_backup`) при прерывании `mobile_net_renew()` в `trap` и при раннем запуске `post-fs-data.sh` / `service.sh` после перезагрузки, а также очистка зависших lock-файлов по PID.
  - Удалено принудительное отключение `private_dns_mode off` из `apply_network_tweaks()` — пользовательские настройки Private DNS (DoT) больше не сбрасываются при каждом запуске службы.
  - `check_latency` теперь считывает кастомный Cloudflare Worker из `$TELEWEB_DIR/custom-cf-worker`; `bpf_tether_offload_detach` пропускает повторные вызовы `settings` и выключенные интерфейсы; в `uninstall.sh` добавлена полная очистка `teleweb-mss` и IPv6-фильтров `OUTPUT`.
- **Исходящие прокси, пулы и инвалидация кэшей (`Proxy, Pool & Cache Safety`)**:
  - В `dialHTTPConnect` добавлены дедлайны по `ctx.Deadline()` с немедленной отменой через `context.AfterFunc` и закрытием `resp.Body`; в fallback-ветке SOCKS5 запоздавший `net.Conn` закрывается при отмене контекста; добавлена корректная поддержка IPv6-литералов без порта (`normalizeProxyHostPort`).
  - `WsPool.Close()` теперь корректно ожидает завершения горутины ротации `StartRotation()` через `refillWg`.
  - Внедрена автоматическая очистка idle HTTP/2-соединений DoH и H2-моста (`resetDoHIdleConnections`, `resetH2IdleConnections`) при изменении конфигурации `outbound_proxy` и флагов в `setConfig`.
- **Перехватчик WinDivert и Windows GUI (`Windows Interceptor & UI Reliability`)**:
  - `configureNATPortRange()` опрашивает актуальный динамический диапазон портов ОС через `netsh int ipv4 show dynamicport tcp` независимо от локали Windows с сохранением legacy fallback; в `allocNatEntry()` устранены пропуск верхнего порта и риск переполнения `uint16` при `natPortLast = 65535`; `parseTCPv4()` отсекает непервые IPv4-фрагменты.
  - Разделена жизнеспособность IPv4 и IPv6 петель WinDivert (`running` vs `runningV6`, единый раннер `runRecvLoop`): отказ IPv6 больше не останавливает IPv4, а сбой IPv4 освобождает все хендлы немедленно.
  - Повышение прав до администратора (`--replace`) дожидается освобождения `singleMutexH` без разрыва активного прокси при отмене UAC; выход из трея (`wndProc`) перенесён в горутину под `trayQuitStarted`; `trackedDial` немедленно удаляет порт при конфликте стороннего процесса (`isLocalAddrInUse`); `guiState.refresh()` вынесен из-под `st.mu.Lock()`.
- **WebUI, Cloudflare Worker, фаервол и очистка кодовой базы**:
  - Исправлена очистка журналов в десктопном WebUI (`hasDesktopBridge()`), добавлено редактирование публичных IP-адресов при экспорте логов на Android, исправлены CSS-переменные `--md-sys-color-*`, классы `.btn.tonal`/`.btn.text`/`.s16` и гонка `bindConfigToggle`.
  - В `worker/cloudflare-worker.js` исправлено копирование любых представлений `ArrayBuffer.isView` (`DataView` / типизированные массивы).
  - Проверки `rulesHealthy` / `ip6RulesHealthy` объединены в чистый read-only предикат `familyRulesHealthy` без мутаций `PREROUTING`/`TCPMSS` в `watchdog`; удалены осиротевшие заглушки `embeddedWebrootFS()`, мёртвая `drain_iptables_rule` и небезопасная мёртвая ветка в `mtprotoPacketFramer.feed` с переиспользованием backing-буферов; унифицированы DoH/DNS, `tailLog` и чтение иконок APK, добавлены новые регрессионные тесты.

### Изменения в v0.2.5:

- **Корректная проверка жизнеспособности процессов на Linux (`Linux Liveness EPERM Parity`)**:
  - В `src/sys_linux.go` функция `isPidAlive(pid)` теперь возвращает `true` при получении ошибки `syscall.EPERM` (приведена в паритет с `sys_other.go`).
  - Процессы, существующие в системе под другими UID или изолированные песочницами (в средах KernelSU / APatch / Magisk и системных сервисах), больше не считаются ложно завершёнными при вызове `kill(pid, 0)`.
- **Подавление ложных сбоев при закрытии сокетов на Windows (`WSAECONNABORTED 10053 Fix`)**:
  - В классификатор нейтральных ошибок `isNeutralError` добавлены паттерны `aborted by the software` и `connection was aborted` (`WSAECONNABORTED (10053)`).
  - Штатные разрывы сессий со стороны официальных и сторонних клиентов Telegram на Windows больше не засчитываются как ошибки реле и не вызывают ложного штрафования маршрутов.
- **Отказоустойчивость и динамическое восстановление пула WSS (`WsPool Adaptive Backoff & Reset`)**:
  - **Прогрессивный бэкофф при сбоях**: для каждого слота пула (`poolSlot`) внедрён трекинг последовательных ошибок пополнения (`slotBackoff`). Задержки масштабируются (15с -> 30с -> 60с), предотвращая батарейный жор и спам в сеть при недоступности конкретного DC.
  - **Мгновенный сброс кулдауна (`ResetBackoff`)**: при первом же успешном подключении живого клиента к дата-центру бэкофф немедленно аннулируется, гарантируя моментальное возобновление фонового предпрогрева сокетов.
- **Атомарная потокобезопасная ротация журнала (`Log Rotation Concurrency Guard`)**:
  - Сброс, усечение (`Truncate(0)`) и перезапись хвоста в `rotateLogFile` переведены под строгий мьютекс `logMu`.
  - Устранена гонка данных с параллельными вызовами `logf()`, исключён риск опустошения или повреждения активного файла `tgws.log` при высокой нагрузке.
- **Жёсткий лимит предупреждений процессов (`warnProtect Upper Bound`)**:
  - Потолок карты `protectWarnings` приведён к строгому инварианту `count >= 128` с принудительным вытеснением устаревших записей, исключая утечку памяти на мобильных устройствах при циклическом рестарте процессов с динамическими PID.
- **IPv6-совместимость в десктопном трекере соединений (`trackedDial IPv6 Support`)**:
  - Функция `trackedDial` адаптирована к адресному семейству назначения: при исходящем подключении к IPv6 локальный слушатель для резервирования порта открывается на `tcp6, "[::1]:0"`, устраняя сбои на машинах с раздельной конфигурацией стека IPv4/IPv6.
- **Точный слайсинг хвоста логов (`readLogTailBytes Boundary Fix`)**:
  - Исправлено граничное условие поиска переноса строки `
` (`idx >= 0`), обеспечивающее корректное отсечение неполных строк при экспорте диагностики и ротации лога даже в случаях, когда `
` совпадает с концом прочитанного блока.
- **Инженерные стандарты и документация (`AGENTS.md`)**:
  - Полностью переработано и стандартизировано руководство по архитектуре, Git-жизненному циклу с cherry-pick между ветками, инвариантам безопасности и 8-таргетной матрице сборки.

### Изменения в v0.2.4:

- **Устранена утечка памяти в Windows-демоне**: ротация `tgws.log` и экспорт диагностики читали весь файл в память, чтобы получить последние 128 КБ. При размере журнала в 2,8 ГБ это приводило к `heapLiveBytes` ~3 ГБ и RSS `tgws serve` 5,7 ГБ; если аллокация не удавалась, журнал вообще не ужимался. Теперь читается только хвост ограниченного размера (`ReadAt`), память демона — десятки МБ независимо от размера файла.
- **CDN203: закрыта возможность туннелирования на произвольный порт**: прозрачное правило перехватывает диапазон CDN только по IP, а `SO_ORIGINAL_DST` сохраняет порт, который запросил клиент. Теперь допускается только порт 443, а прямой диал всегда идёт на канонический адрес CDN203.
- **HTTP/2-мост для медиа ограничен по памяти**: буфер переупорядочивания ответов теперь имеет предел (32 записи / 4 МБ) и защиту от повторной доставки sequence number. Раньше один зависший POST мог накапливать ответы по 16 МБ до OOM на Android.
- **WinDivert и NAT**: пул портов теперь выбирается вне динамического диапазона ОС (читается из реестра), а возвратный путь проверяет полный кортеж, а не только порт. Иначе при расширении динамического диапазона чужие loopback-подключения переписывались как потоки Telegram. Исправлена обработка не-первых IPv6-фрагментов — их полезная нагрузка больше не читается как TCP-заголовок.
- **Надёжность соединений**: гонка кандидатов больше не вырождается в последовательный перебор при быстрых отказах (таймер stagger — единственный планировщик); прямой TCP-релей корректно обрабатывает IPv6; ротация лога больше не блокирует все вызовы `logf` на fsync.
- **Графический интерфейс Windows**: при повышении прав до администратора теперь корректно завершаются дочерний демон, трей и мьютекс одиночного экземпляра; текстовые поля больше не обновляются из фоновой горутины (гонка с UI-потоком).
- **Сеть и диагностика**: кнопка «Сброс сети» выключает только тот локальный прокси, который указывает на собственный слушатель TeleWEB, а не любой `127.0.0.1`; `tgws status` теперь корректно показывает счётчик подавленных дублей лога; все пять точек запуска используют единую процедуру с согласованными таймаутами.
- **Cloudflare Worker**: бинарные WebSocket-кадры копируются синхронно до отправки в TCP — устранена передача освобождённого буфера, которая могла нарушить синхронизацию MTProto CTR.
- **Внутреннее**: удалён мёртвый счётчик DC и неиспользуемые параметры, унифицированы телеметрия CF-Ray/PoP и получение адреса DC2, проверка PID на не-Linux платформах использует signal 0, WebUI приостанавливает опрос в скрытой вкладке.

### Изменения в v0.2.3:

- **Сохранение и распознавание кодов ошибок Cloudflare 1015/1027 (Rate Limit Backoff Fix)**:
  - В `cleanHTTPErrorBody` устранена маскировка кода ошибки HTML-тегом `<title>`: при ответах Cloudflare с заголовком страницы `Attention Required!` и ошибкой `Error 1015: You are being rate limited` в теле страницы функция формирует комбинированное сообщение с обязательным сохранением кода.
  - В `routeHTTPRejection` добавлено распознавание кодов 1015 и 1027 для категоризации как `routeRejectRateLimit`, что активирует корректный 3-минутный экспоненциальный backoff вместо короткого кулдауна 403 Forbidden.
- **Расширение фильтра российских PoP Cloudflare (RU PoP Bypass Expansion)**:
  - В список детектируемых российских PoP-кодов (`isRussianPoP`) добавлены локации `SVO` (Москва Шереметьево), `ROV` (Ростов-на-Дону Платов) и `KZN` (Казань), исключающие направление трафика на узлы под ТСПУ/DPI-замедлениями.
- **Защита шлюза CDN203 и очистка страйков Cloudflare Workers**:
  - Внедрена строгая проверка `isCDN203IP` в `handleCDN203`, гарантирующая допуск только верифицированных IP-диапазонов дата-центров Telegram и предотвращающая несанкционированное использование прокси.
  - Регулярная очистка устаревших страйков воркеров в `sweepRouteCaches` для восстановления доступности после истечения карантина.
- **Интеграция оптимизаций из апстримов**:
  - Экспоненциальный backoff со случайным джиттером (Full Jitter) при повторном выборе маршрутов.
  - График раннего перезапуска DoH/CF-обновлений при старте системы до готовности сетевого стека.
  - Ограничение буферов H2-медиа и проверка доступности файловых дескрипторов ОС.
- **Улучшения WebUI и типографики**:
  - Применение стандарта `better-design`: минимальный размер шрифтов >= 12px, режим `tabular-nums` для битрейтов и счётчиков трафика, увеличенные области нажатия (touch targets >= 48dp) на мобильных устройствах.
  - Дедупликация и лимитирование штормовых записей в логах `tgws.log`.

### Изменения в v0.2.2:

- **Индикатор и панель режима скрытия в стиле bindhosts (WebUI + Go API)**:
  - В бэкенд (`detectStealthStatus`, `StealthStatus`) добавлено автоматическое определение активного механизма скрытия по таксономии **bindhosts**: `Режим 9` (`ksu_susfs_bind_kstat`), `Режим 1` (`ksu_susfs_bind`), `Режим 10` (`ksud_kernel_umount`), `Режим 6` (`ksu_source_mod`), `Режим 2` (`zygisk_umount` для ReZygisk / NoHello / ZygiskNext / Zygisk-Assistant / NeoZygisk) и `Режим 0` (`Default`), а также определение Root-менеджера (`KernelSU Next` / `KernelSU` / `SukiSU` / `APatch` / `Magisk`), фич SuSFS и статуса SELinux.
  - В верхнюю панель WebUI (только на Android) добавлена кнопка-пилюля `#mode-btn` с номером активного режима, а также нижняя шторка управления (`#stealth-sheet`, также открывается 5 нажатиями на карточку статуса), пункт в «Настройках» и строка статуса скрытия в «Экспресс-диагностике».
  - Добавлены API-команды `setStealth` (`auto` / `on` / `off`) и `applyStealth` для переключения политики скрытия (`stealth` / `no_stealth`), заморозки описания в `module.prop` и повторного применения правил SuSFS без перезагрузки демона.
- **Устранение зависания на Android 17 + KernelSU Next (`App Discovery Freeze Fix`)**:
  - Определение UID и путей APK переведено в первую очередь на прямое чтение `/data/system/packages.list` и сканирование `/data/app/.../base.apk` без запуска блокирующих подпроцессов `pm` / `cmd package`.
  - В `lib.sh`, `action.sh` и `src/main.go` для запасных вызовов подпроцессов добавлены жёсткие таймауты (`timeout` / `WaitDelay = 500ms`), устраняющие зависание WebUI при проверке архитектуры и запуске транспорта.
- **Исправление запуска нативного GUI на Windows (`Win32 GUI Deadlock Fix`)**:
  - Устранён дедлок на `mainHwndMu` при инициализации окна и проверке одиночного экземпляра в `win32_gui_windows.go`.

### Изменения в v0.2.1:

- **Исключение служебных зондов связности (Fix Non-MTProto Probe Loop)**:
  - Адрес `194.221.250.50/32` исключён из таблиц перехвата и маршрутизации. Хост используется официальными и альтернативными клиентами (Nekogram) для TLS-проверок доступности сети (с SNI `www.google.com`) и не является MTProto дата-центром.
  - Устранён бесконечный цикл ошибок `unsupported MTProto transport tag` и паразитный расход WSS-ресурсов при фоновом зондировании.
- **Быстрый отказ для non-MTProto трафика (Non-MTProto Fast-Fail)**:
  - В `serveConn` добавлена валидация стартового заголовка `decryptMTProtoInit`: если входящий поток не является MTProto Obfuscated2 (например, обычный TLS ClientHello или HTTP), туннель к Cloudflare WSS не открывается, соединение закрывается немедленно без напрасных затрат на хэндшейк.
- **Санитизация HTTP-ответов и защита логов от HTML (Clean Cloudflare Errors)**:
  - Добавлена функция `cleanHTTPErrorBody`: при сбоях WSS-апгрейда сырая HTML-разметка Cloudflare (`<div id="cf-error-details">`, `<!DOCTYPE html>`) очищается. В лог выводится только компактный статус (например, код ошибки воркера `Error 1101` или `<title>`), исключая многострочные дампы в `tgws.log`.
- **Защитный сброс IPv6 при отсутствии модуля ядра (IPv6 Filter TCP-Reset Fallback)**:
  - Если ядро Android не поддерживает таблицу `nat` для IPv6 (`Table does not exist`), TeleWEB автоматически устанавливает в таблицу `filter` правила `REJECT --reject-with tcp-reset` для диапазонов Telegram IPv6 (`2001:b28::/32`, `2a0a:f280::/32`).
  - Telegram получает мгновенный отказ TCP RST и сразу подключается через рабочий IPv4 WSS без 2-секундных зависаний на тайм-аутах RKN/TSPU.
  - Устранено дублирование предупреждений `can't initialize table nat` на каждом тике сторожевого таймера.

### Изменения в v0.2.0:

- **Автономный сброс застрявших медиа-сессий (Media Relay Stall Circuit Breaker)**:
  - Внедрён независимый счётчик страйков `globalMediaCircuitBreaker` с контролем зависания медиа-слотов (>15с при отправке >16 КБ и приёме <4 КБ).
  - Автоматический сброс застрявших соединений и прогрессивный карантин проблемных эджей/фронтов (60с при 1 страйке, 10 минут при повторных).
  - Мгновенный сброс штрафов при успешном получении ответа от дата-центра.
- **Изоляция локальных сетевых сбоев (Local Network Outage Isolation)**:
  - Анализ ошибок `ENETUNREACH`, `EHOSTUNREACH`, `ENETDOWN` при отключении Wi-Fi или смене базовой станции.
  - Защита пула маршрутов от ложного штрафования при падении локального сетевого интерфейса.
- **Автоматический кулдаун при сбоях DoH (DoH Outage Fast-Fail)**:
  - При полной недоступности DNS-over-HTTPS резолверов активируется 30-секундный период кулдауна с фоновым зондированием раз в 5 секунд.
  - Предотвращение накопления пачки 2-секундных таймаутов на каждом входящем соединении при отсутствии внешнего интернета.
- **Устранение утечки буферов фреймов и аллокаций на куче (Zero-Copy Pool & Frame Leak Fix)**:
  - Устранена критическая утечка 64 КБ буферов при пустых бинарных WebSocket-фреймах (`op == 2`, `len == 0`) — гарантированный возврат буфера в пул.
  - Устранена аллокация на куче при каждом вызове `releaseFrame`: `readFrame` теперь возвращает `bufPtr *[]byte`, который возвращается в `sync.Pool` напрямую без создания заголовка среза на куче.
- **Векторизованное маскирование WebSocket (64-bit SIMD-Friendly Masking)**:
  - Реализовано поблочное XOR-маскирование по 8 байт за шаг через `binary.NativeEndian.Uint64`.
  - 8-кратное сокращение итераций цикла маскирования, ускорение горячего пути в 4.5–6 раз.
- **Бесблокировочная статистика подключений (Lock-Free DC Counters)**:
  - Мьютекс `statsMu` и форматирование строк исключены из горячего пути подключения к дата-центрам; перевод на `[6]atomic.Int64`.
- **Поддержка Outbound Proxy для обновления пула Cloudflare**:
  - `refreshCFDomains` теперь использует настроенный SOCKS5/HTTP `outbound_proxy` при загрузке актуального списка доменов с GitHub raw.
- **Безопасная диагностика и санитизация логов (PII / IP Redaction)**:
  - В WebUI и CLI добавлен режим экспорта логов с маскированием публичных IP-адресов.
  - Ротация `tgws.log` теперь строго сохраняет границы строк, предотвращая появление битых UTF-8 символов.
- **Фильтрация цензурируемых PoP для DC1**:
  - Приоритетный хост `kws1.pclead.co.uk` теперь проверяется на принадлежность к российским эджам Cloudflare (`isRussianPoP`).
- **Синхронизация дескриптора окна Windows GUI**:
  - `enumWindowsCallback` переведен на вызов `setMainHwnd(hwnd)` для согласованной работы с `mainHwndMu`.

### Изменения в v0.1.14:

- **Стабилизация передачи медиа и откат на WSS (HTTP/2 Media Bridge)**:
  - Устранена критическая ошибка префлайта H2 (`tryBridgeH2Media`), ошибочно принимавшая HTTP 405 (`Method Not Allowed`) от Cloudflare фронтов за успешное согласование, что приводило к паразитному перехвату медиа-сессий и их разрыву из-за последующего отклонения `POST /api`.
  - Внедрена строгая проверка HTTP/2 с обязательным кодом ответа `2xx`, 10-минутный карантин недоступных H2-хостов и бесшовный автоматический откат на проверенный WSS-транспорт (`dialTelegramWS`), полностью восстановивший загрузку и скачивание медиа на всех платформах.
  - В пресетах маршрутизации WebUI («Турбо / Медиа» и «Анти-блокировка») экспериментальный H2 мост отключен по умолчанию (`h2MediaEnabled: false`).
- **Устранение сбоев подключения на Windows (WinDivert & Watchdog)**:
  - Увеличен буфер пакетов WinDivert (`winDivertBufferSize = 67584` байт), исключающий ошибку `ERROR_NOACCESS` (998) при пакетах максимального MTU.
  - Защита от остановки циклов перехвата при транзиентных ошибках чтения пакетов: продолжение работы вместо аварийного завершения.
  - Автоматическое самовосстановление редиректора в сторожевом таймере (Watchdog) и цикле демона при сбоях службы/драйвера.
  - Детектор зависаний (`stalled()`) строго изолирован для Cloudflare Worker и больше не разрывает соединения на обычных фронтах и передаче медиафайлов.
- **Диагностика соединений и зонд Cloudflare (`cftest`)**:
  - Встроенный зонд для экспресс-проверки доступности фронтов Cloudflare и Cloudflare Worker через WebUI и CLI API (`cftest`).
  - Измерение RTT/задержки рукопожатия TLS и WebSocket, определение активного PoP и идентификатора `CF-Ray`.
  - Корректная обработка прямых Anycast IP-адресов без паразитного добавления префикса `kws2.`.
- **Поддержка пользовательских сертификатов (Android User CA)**:
  - Автоматическое чтение и доверие пользовательским сертификатам Android из `/data/misc/user/0/cacerts-added` наряду с системным хранилищем.
- **Устранение гонок данных и утечек сокетов в `WsPool`**:
  - Потокобезопасная синхронизация DoH-эндпоинтов через `sync.RWMutex` (`getDoHEndpoints`/`setDoHEndpoints`).
  - Добавлена синхронизация активных горутин рефилла пула предпрогретых сокетов (`refillWg sync.WaitGroup`) и метод полного останова `Close()`.
  - Устранена утечка сокетов при отключении пула (`writePoolSize(0)`): фоновые подключения немедленно закрываются, если размер пула равен нулю.
- **Приватность DNS и защита от утечек в SOCKS5**:
  - Разрешение доменных имён в SOCKS5 переведено на защищённый DoH (при его включении) без утечек открытых UDP-запросов к DNS провайдера.
  - Строгая валидация назначений: запросы к веб-ресурсам (`web.telegram.org`, `t.me`), резолвящиеся в веб-CDN, отклоняются на уровне SOCKS5 кодом `REP=2` (Connection not allowed) вместо попытки передачи веб-трафика в MTProto-транспорт.
- **Обучение DC для разделяемых ingress-адресов Telegram**:
  - Исправлена логика `learnDC`: разделяемый ingress-адрес `149.154.174.100` (DC1/DC3) теперь корректно обучается для сессий DC3 без ошибочного отбрасывания.
- **Оптимизация блокировок и масштабируемости**:
  - Снята блокировка `appCacheMu` во время медленных дисковых операций и вызовов подпроцессов (`pm`/`dumpsys`) в `discoverActiveTelegramClients`.
  - Устранено удержание мьютекса во время выполнения дискового `load()` в `cachedFileRead`, исключены дедлоки при вложенных чтениях конфигураций.
  - Добавлено кэширование кастомного домена Cloudflare (`customCFDomainCached()`).
- **Детектор зависаний Worker и перемаршрутизация**:
  - Обнаружение «тихих» зависаний стриминга в Cloudflare Worker с автоматическим временным карантином.
  - Автоматическое переключение на sibling DC при получении кода ошибки `-444` (Invalid DC).
- **Интерфейс и оформление**:
  - Windows: обновлённая эргономика нативного интерфейса в тёмном стиле Fluent Design.
  - WebUI: рестайлинг полей ввода тонкой настройки адресов в капсульные карточки-пилюли.

### Изменения в v0.1.13:

- **Поддержка раздачи интернета (Wi-Fi Hotspot & USB Tethering)**:
  - Слушатель локального прокси на Linux/Android переведён на `0.0.0.0` и `[::]`, благодаря чему перехваченные через `PREROUTING -j REDIRECT` пакеты с сетевых интерфейсов точки доступа (`wlan0`, `rndis0`) принимаются штатно вместо немедленного сброса `TCP RST`.
  - Добавлена переадресация цепочки `PREROUTING` в `TELEWEB` для IPv4 (`iptables`) и IPv6 (`ip6tables`).
  - Реализовано снятие аппаратного BPF-оффлоада (`schedcls_tether_*`) на Android 13–15, предотвращающее обход пакетных фильтров ядром при форвардинге трафика.
  - Оптимизирован параметр ядра `net.ipv4.tcp_autocorking=0` для устранения задержек в 20–40 мс при отправке пакетов MTProto.
- **Актуализация официальных диапазонов Telegram (CIDR)**:
  - В таблицы перехвата, классификатора дата-центров и SOCKS5 добавлены префиксы: `95.161.64.0/20` (DC2 Amsterdam AS62041), `172.121.110.0/24`, `142.252.58.0/24` и CDN-эндпоинт `194.221.250.50/32`.
- **Обход цензурируемых Cloudflare PoP (Russian Edge Avoidance)**:
  - Добавлено автоматическое отслеживание кодов PoP (`DME`, `LED`, `KJA`, `SVX`, `OVB`) из заголовков `CF-Ray`.
  - Внедрена двухпроходная фильтрация кандидатов гонки соединений с приоритетом зарубежных эджей и отключением аффинити к заблокированным локальным серверам.
- **Устранение гонки данных в HTTP/2 Media Bridge**:
  - В функцию `dispatchH2Post` добавлено изолирующее копирование среза полезной нагрузки (`bodyCopy`), исключающее повреждение отправляемых пакетов при параллельной перезаписи буфера фреймера в цикле чтения.
- **Оптимизация сетевых сокетов и утечек ресурсов**:
  - Включён TCP Keep-Alive (период 30 с) на входящих клиентских сокетах для своевременного закрытия соединений уснувших клиентов.
  - Ликвидирована утечка памяти в `domainLastPoP` (регулярная очистка устаревших доменов в `sweepRouteCaches`).
  - Добавлены защитные таймауты для внешних вызовов `exec.Command` (`net-renew`, `getprop`).
  - Удалён неиспользуемый код (`openInBrowser` в `desktop.go`).
- **WebUI и диагностика**:
  - Обновлённый Material Design 3 Expressive с динамическим Monet-движком, повышенным контрастом и улучшенной адаптивностью.
  - Добавлена функция обновления сотового IP (`net-renew`) через кратковременный сброс RAT без отключения точки доступа Wi-Fi.
  - Точечная очистка таблицы `conntrack` только для подсетей Telegram.
  - Ротация журналов при превышении размера 512 КБ для защиты флэш-памяти.
- **Документация**:
  - Добавлена полная англоязычная версия документации `README_EN.md` с переключателем языков.

### Изменения в v0.1.12:

- **Новый нативный интерфейс Windows (WinUI 3 & Windows 11 Fluent Design)**:
  - Полноценная компоновка `NavigationView` с левым навигационным сайдбаром, вертикальным акцентным индикатором активности и эргономичным переключением разделов («Состояние», «Маршрутизация», «Журнал событий»).
  - Поддержка материалов Windows 11: DWM Mica System Backdrop, системный тёмный заголовок `#202020`, рамка `#383838` и скруглённые углы окна.
  - Настройки маршрутизации по паттерну `SettingsCard`: компактные карточки с описанием параметров (CF Priority, CF Balance, Multi-DoH, H2 Media, Test DC, CDN203), Fluent-переключателями и сегментированным выбором пула сокетов.
  - Паттерн `InfoBar`: нативное оповещение о запуске без прав Администратора с кнопкой быстрого перезапуска с UAC для активации перехвата WinDivert.
  - Цветовая система WinUI 3 Dark Mode на базе Segoe UI Variable и акцентного цвета `#60CDFF`.
- **Стабильность окна и трея на Windows**:
  - Устранён дедлок `GetWindowTextLengthW` в механизме поиска окна, приводивший к зависанию цикла отрисовки Gio и блокировке меню в системном трее.
  - Устранено мерцание консоли при старте, установлена нативная иконка в трее и панели задач.
- **Отказ от WebUI в десктоп-версиях**:
  - WebUI полностью выведен из состава Windows и Linux сборок в пользу нативного Fluent-интерфейса и CLI; размер бинарников уменьшен благодаря отказу от встраивания веб-ассетов. WebUI остаётся исключительно интерфейсом модуля Android (KernelSU / APatch / Magisk).
  - В системном трее оставлены только необходимые действия службы без внешних переходов в браузер.
- **Исправления ядра и сетевого транспорта**:
  - `cf_h2`: исправлена очистка буфера фреймера H2 при передаче медиапотоков.
  - `redirect_windows`: закрыта утечка неперехваченных пакетов IPv4 при заполнении таблицы NAT WinDivert (трафик сбрасывается, исключая прямой обход).
  - `socks`: оптимизирован кэш сопоставления DC Telegram при SOCKS5-подключениях.

### Изменения в v0.1.11:

- **Проверка TLS вернулась**: файл `fronting-sni` больше не отключает проверку сертификата на всех соединениях. Прямые диала до Telegram и Worker проверяются всегда, а на Cloudflare-фронтах с подменой SNI сертификат всё равно обязан сходиться к системному хранилищу — подсунуть самоподписанный сертификат больше нельзя.
- **Волна таймаутов или 429 больше не выключает транспорт на минуты**: пауза перед повторной попыткой укладывается в бюджет клиента, и в пуле всегда остаётся хотя бы один живой фронт. Раньше после такой волны список кандидатов схлопывался до прямых IP, которые в цензурируемой сети заблокированы.
- **«Тестовые датацентры» больше не чёрная дыра**: тумблер применяется только к DC1–DC3, у которых есть тестовый адрес. DC4/DC5 продолжают работать по обычному маршруту вместо мгновенного обрыва.
- **Выход из GUI гасит всё**: Ctrl+C и закрытие окна убирают дочерний `tgws serve`, перехват WinDivert и иконку трея; раньше демон оставался работать без интерфейса.
- **IPv6**: пакеты с extension-заголовками (Hop-by-Hop, Routing, Destination Options, Fragment, AH) больше не проскакивают мимо WSS; при исчерпании NAT-портов пакет дропается, а не уходит напрямую; неудачная установка правил `ip6tables` повторяется вотчдогом, а не остаётся сломанной до перезапуска.
- **Надёжность H2-моста и релеев**: ошибка кадрирования рвёт сессию вместо расшифровки мусора, а прямой TCP-релей корректно делает half-close, поэтому финальный ответ не теряется.
- **Внутреннее**: ограничения кэшей теперь действуют на пути записи, а не только в часовой уборке; таймауты у pprof; циклы `accept` не крутят CPU на EMFILE; выгрузка драйвера WinDivert не держит мьютекс; дедуплицированы fail-cache, idle-watchdog и кадрирование; вычищен мёртвый код.

### Изменения в v0.1.10:

- **Лимит памяти убран по-настоящему**: `service.sh` больше не экспортирует `GOMEMLIMIT=48MiB`. В v0.1.6 лимит убрали из кода, но экспорт в скрипте запуска модуля остался, и рантайм продолжал держать потолок кучи: при активном обмене медиа сборщик уходил в спираль (в разборе — 227 % CPU на Realme). Фактически лимит действовал во всех сборках с v0.1.7 по v0.1.9, независимо от правок в Go-коде. От ручного тюнинга осталась только переменная `GOGC=50`.
- **`status.json` снова лёгкий**: рефакторинг сборки статуса в v0.1.9 вернул в снимок хвост журнала, поэтому файл раз в 5 секунд снова разрастался. Журнал остался только в ответе API и в WebUI. Оба теста снимка проходили на пустом каталоге и ничего не проверяли; теперь они пишут настоящий `tgws.log`, так что такая регрессия не пройдёт незамеченной.
- **Внутреннее**: в предрелисный чек-лист добавлена проверка `git grep -n GOMEMLIMIT android -- '*.sh'` — потолок кучи, возвращённый в скрипты, больше не дойдёт до сборки релиза.

### Изменения в v0.1.9:

- **Честный список клиентов Telegram**: клиентом считается пакет из кураторского списка или приложение с нативными библиотеками Telegram (`libtmessages`, `libtgnet`, `libtdjson`). Поиск по подстрокам имени пакета («gram», «tele», «ime», «plus», «tg») удалён — из-за него в списке оказывались Instagram, `com.android.server.telecom`, telephony-сервисы, пакеты OnePlus и случайные приложения. Обнаружение по живому трафику проверяется тем же критерием и ведёт негативный кэш, чтобы не переоткрывать APK на каждом тике ватчдога.
- **Скан приложений одним вызовом**: пути к APK берутся из `pm list packages -f -U` (раньше — отдельный процесс `pm path` на каждый установленный пакет), а из кэша выбрасываются выдуманные имена, оставшиеся от прежних версий.
- **Лёгкий `status.json`**: файл больше не тащит base64-иконки приложений и хвост лога — они остаются только в ответе API и в WebUI, а запись раз в 5 секунд стала в разы дешевле.
- **Диагностика нагрузки и памяти**: в статусе появились `gcNum`, `gcCpuPercent`, `gcPauseAvgMs` и `heapLiveBytes` (снимаются из `runtime/metrics`, без остановки мира), а переменная `TELEWEB_PPROF=127.0.0.1:6060` поднимает pprof — только на loopback. В журнале WebUI показывается «Свёрнуто повторов: N», чтобы шторм одинаковых строк не выглядел тишиной.
- **Перехват Telegram IPv6 на Windows**: отдельная пара хендлов WinDivert и своя NAT-таблица по 16-байтовым адресам; всё, что не относится к диапазонам Telegram, возвращается стеку без изменений. Флаг `ipv6_capture` (по умолчанию включён) выключает перехват.
- **Надёжнее NAT на Windows**: очистка записей по RFC 5382 (4 минуты для незавершённого рукопожатия, 2 ч 04 мин для установленного соединения вместо единых 6 минут), восстановлен `SO_LINGER(0)` против шторма SYN-ретраев на отменённых соединениях, а исчерпание диапазона локальных портов пишется в лог.
- **Нативный GUI для Windows**: актуальное окно Material 3 с треем, единственным экземпляром и тёмным заголовком DWM; сборка идёт в GUI-подсистеме, поэтому двойной клик открывает окно без консоли позади, а запуск из командной строки по-прежнему печатает вывод.
- **WebUI**: HTTP-эндпоинт принимает и сырой JSON, и base64-форму, которую присылает встроенный мост.
- **Внутреннее**: сборка `Status` из одного места с тестом-стражем от забытых полей, тестируемый гейт Android, дедупликация мёртвого кода и тестовых заготовок, чистый `gofmt`.

### Изменения в v0.1.8:

- **Синхронизация диапазонов Telegram IPv6**: добавлены официальные подсети `2001:b28::/32` (`2001:b28:f23d:f001::/64`, `f003`, `f005`, `/48`) и `2a0a:f280::/32` (Telegram Messenger Network) во все префиксные маппинги ядра и SOCKS5.
- **Параллельный Dual-Stack слушатель**: локальный прокси теперь слушает параллельно на `127.0.0.1:17841` и `[::1]:17841`, принимая прозрачно перенаправленный IPv6-трафик (`ip6tables -j REDIRECT`).
- **Исправление битовой маски `prefixLast` в WinDivert**: устранён критический дефект сдвига бит (`<<` вместо `>>`), приводивший к перехвату 254 чужих подсетей (65 000+ посторонних IP-адресов) драйвером на Windows; восстановлен перехват пула `91.105.193.0/24`.
- **Устранение утечки службы WinDivert**: обеспечена надежная выгрузка драйвера при остановке демона и плавная обработка системных сигналов завершения (Graceful Shutdown) без зависания драйвера в ядре Windows.
- **Защита от сбоев в Windows NAT**: методы `As4()` защищены проверкой адреса, добавлены блоки `recover()` в потоки перехвата пакетов.
- **Прямые Web-эндпоинты DC1/DC3/DC5**: добавлены официальные IP-адреса ингрессов `149.154.174.100` (DC1, DC3) и `149.154.170.100` (DC5) в кандидаты прямого подключения.
- **Anycast IP-бутстрап DoH**: резолвер DoH теперь использует прямые Anycast IP (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `94.140.14.14`) при блокировке или отравлении системного DNS.
- **DoH в Cloudflare Workers**: подключен параллельный DoH-резолвинг для кастомных воркеров (`*.workers.dev`).
- **Профиль uTLS Firefox**: добавлено автоматическое чередование TLS-фингерпринтов (Chrome/Firefox) и флаг `utls_firefox` для обхода выборочных блокировок по отпечатку TLS.
- **Сканирование сокетов IPv6 на Android**: исправлен парсер `/proc/net/tcp6` для 32-байтных шестнадцатеричных адресов и обеспечено автообнаружение Telegram-клиентов по IPv6.
- **Синхронизация буферов H2 Media Bridge**: емкость очереди ответов увеличена до 16, исключая взаимные блокировки горутин при параллельном скачивании медиа.
- **Очистка мертвого кода**: удалены недостижимые проверки портов и неиспользуемые поля кэшей.

### Изменения в v0.1.7:

- **Защита Cloudflare от HTTP 429 (WAF Error 1015)**: семафор глобального ограничения параллельных рукопожатий (`maxConcurrentCFDials = 4`) и соблюдение заголовка `Retry-After` до 5 минут при получении 429/503.
- **Аффинити доменов по DC (Per-DC Domain Affinity)**: успешные фронт-домены Cloudflare запоминаются отдельно для каждого DC и пробуются первыми в гонке подключений.
- **Устранение «заморозки» обучения DC (LRU Eviction)**: таблица `learnedDCs` теперь использует вытеснение старых записей до 192 при достижении лимита 256, предотвращая прекращение обучения новых IP датацентров Telegram.
- **Очистка памяти и карантина воркеров**: устранена утечка `workerCooldowns` благодаря оппортунистическому удалению истёкших ключей и их очистке в периодическом сборщике `sweepRouteCaches`.
- **Энергосбережение и Deep Sleep**: пул соединений `WsPool` больше не создаёт циклических фоновых переподключений каждые 90 секунд при отсутствии клиентской активности (> 10 минут), позволяя устройству уходить в глубокий сон. Логирование сторожевого таймера в простое снижено до 1 раза в 10 минут.
- **Интеграция Action-скрипта (Magisk/KernelSU)**: поддержка команд `--toggle`, `start|boot`, `stop` в `action.sh` для интеграции с Quick Settings и системными скриптами.
- **Оптимизация аллокаций и памяти**: немедленное освобождение буфера `initial` в `mtprotoPacketFramer` после первого фрейма и использование пула буферов `ioBufPool` (32 КБ) в HTTP/2 медиа-мосте.
- **Отказоустойчивость WinDivert**: при критических ошибках получения пакетов `wdRecvPacket` статус редиректора корректно сбрасывается для автоматического перезапуска перехватчика сторожевым таймером.
- **Дедупликация логов**: циклическое подавление повторяющихся строк в `tgws.log` с выводом `[last message repeated N times]`.
- **Устранение дублирования кода**: объединены префиксы Telegram IPv6 между ядром и SOCKS5.

### Изменения в v0.1.6:

- **Anti-DPI TLS Hardening**: принудительное использование классических кривых X25519 и P-256 (отключение Post-Quantum Kyber/ML-KEM) во всех TLS/uTLS-конфигурациях во избежание сбросов соединений DPI ТСПУ на крупных ClientHello (>512 байт).
- **DC-Scoped Cooldown**: изолированный карантин Worker эндпоинтов по конкретному DC при получении HTTP 429/503 без блокировки остальных датацентров.
- **Универсальное определение трафика Telegram**: пакетно-независимая инспекция MTProto-хэндшейка (порты 443, 80, 8443, 5222) и поддержка 100% клиентов, форков и модов Telegram.
- **Поддержка Telegram IPv6**: добавлены подсети `2001:b88::/32` и `2001:67c:4e8::/48` в префиксный маппинг `dcFor` с корректной маршрутизацией к DC1-DC5.
- **Учёт исходящего трафика (Upload)**: точный подсчёт байтов `trafficUpBytes` при загрузке медиафайлов через HTTP/2 мультиплексор.
- **Сетевая оптимизация сокетов**: флаги `SO_REUSEADDR` и `SO_LINGER` в `trackedDial` для исключения гонок портов Winsock (`WSAEADDRINUSE`) и fast-path для не-Telegram назначений.
- **Нативный десктопный DNS**: интеграция `systemDNSResolver` для использования системного стека DNS Windows/Linux вместо обхода через прямой UDP 53.
- **Управление памятью**: убран принудительный лимит памяти 48 МБ (`GOMEMLIMIT`), вызывавший чрезмерную нагрузку на CPU при интенсивном обмене медиа.
- **Desktop UI**: нативный Material 3 интерфейс на Gio для Windows с поддержкой системного трея и темной темы Windows 11.

### Изменения в v0.1.5:

- Корректная остановка `tgws run` по сигналу: правила перехвата снимаются, а не остаются висеть
- WebUI API защищён от cross-site и DNS-rebinding запросов
- Меньше потребление памяти: буферы фреймера освобождаются после крупных медиа-чанков, DNS-резолв не задерживает дайл при готовых прямых IP
- Убран дублирующийся код классификации Telegram-эндпоинтов
- Тесты: сквозной round-trip WSS-туннеля; тест пула больше не открывает реальных соединений
- Периодическая переоценка кэшированного WSS-маршрута (раз в 6 часов) вместо вечного предпочтения одного фронта

### Изменения в v0.1.4:

- Множество улучшений в WSS транспорте

### Изменения в v0.1.3:

- Инлайн сборки бинарников
- Улучшения WSS-транспорта

### Изменения в v0.1.2:

- Фиксы WebUI

### Изменения в v0.1.1:

- Добавлено автообновление модуля
- Обновлено README.md

### Изменения в v0.1.0:

- Добавлена поддержка всех архитектур
- Переделан WebUI на MD3E
