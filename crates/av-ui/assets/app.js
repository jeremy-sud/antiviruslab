"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="aegis-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  let currentView = "home";
  let lastOverview = null;
  let currentLang = "es";

  const I18N = {
    es: {
      tab_home: "Protección",
      tab_quarantine: "Cuarentena",
      tab_activity: "Historial",
      tab_settings: "Ajustes",
      welcome_title: "¡Bienvenido a Aegis Antivirus!",
      welcome_desc: "Tu protección automática ya está lista y funcionando 100% en tu equipo. Elige un modo abajo si quieres personalizarla.",
      welcome_ok: "Entendido",
      pause_15m: "Pausar 15 min",
      btn_quick_scan: "Análisis rápido",
      btn_custom_scan: "Analizar carpeta o archivo",
      btn_scan_go: "Analizar",
      btn_hide: "Ocultar",
      mode_balanced: "Equilibrado",
      mode_balanced_desc: "Uso diario · bajo consumo",
      mode_gaming: "Modo Juego",
      mode_gaming_desc: "Sin avisos ni interrupciones",
      mode_strict: "Estricto",
      mode_strict_desc: "Máxima protección profunda",
      mode_battery: "Ahorro Batería",
      mode_battery_desc: "Ideal para portátiles",
      metric_ram_label: "Uso de memoria",
      metric_ram_hint: "Consumo ligero en segundo plano",
      metric_disk_label: "Espacio usado",
      metric_auto_label: "Protección automática",
      recent_title: "Actividad reciente",
      recent_all: "Ver historial completo",
      q_title: "Archivos en Cuarentena",
      q_desc: "Los archivos peligrosos se aíslan automáticamente aquí. No pueden ejecutarse ni dañar tu equipo.",
      q_show_all: "Ver anteriores",
      alerts_title: "Avisos de seguridad del sistema",
      alerts_desc: "Comportamientos sospechosos detectados automáticamente.",
      history_title: "Historial de revisiones",
      history_desc: "Últimos archivos revisados por Aegis de forma automática o manual.",
      btn_clean_history: "Limpiar historial",
      diag_title: "Comprobar que el antivirus funciona",
      diag_desc: "Ejecuta una prueba segura interna (sin tocar tus archivos) para verificar detección, cifrado y base de datos.",
      btn_run_selftest: "Comprobar ahora",
      set_prot_title: "Protección automática",
      set_rt_title: "Protección en tiempo real",
      set_rt_desc: "Vigila automáticamente tus carpetas para detectar amenazas apenas llegan.",
      set_aq_title: "Aislar amenazas automáticamente",
      set_aq_desc: "Envía los archivos maliciosos a Cuarentena al instante sin interrumpirte.",
      set_desktop_title: "Apariencia y escritorio",
      set_theme_title: "Tema e idioma",
      set_theme_desc: "Elige cómo prefieres ver la interfaz.",
      set_notif_title: "Notificaciones de escritorio",
      set_notif_desc: "Muestra un aviso discreto cuando se bloquea una amenaza (se silencia en Modo Juego).",
      set_autostart_title: "Iniciar con mi sesión",
      set_autostart_desc: "Activa la protección automáticamente al encender tu equipo.",
      sched_title: "Análisis automático programado",
      sched_desc: "Revisa tus carpetas de forma periódica sin interrumpir tu trabajo.",
      btn_run_now: "Ejecutar ahora",
      sched_periodic_title: "Revisiones periódicas automáticas",
      btn_save_schedule: "Guardar horario",
      folders_title: "Carpetas protegidas automáticamente",
      folders_desc: "Aegis revisa automáticamente los archivos que se guarden en estas carpetas y las incluye en el Análisis rápido.",
      btn_add_folder: "Añadir carpeta",
      res_title: "Memoria y espacio en disco",
      res_desc: "Aegis limpia su historial automáticamente para ocupar muy pocos recursos.",
      btn_compact: "Liberar espacio ahora",
      adv_summary: "Opciones avanzadas (para usuarios técnicos)",
    },
    en: {
      tab_home: "Protection",
      tab_quarantine: "Quarantine",
      tab_activity: "History",
      tab_settings: "Settings",
      welcome_title: "Welcome to Aegis Antivirus!",
      welcome_desc: "Automatic protection is already active and running 100% locally. Pick a mode below anytime.",
      welcome_ok: "Got it",
      pause_15m: "Pause 15 min",
      btn_quick_scan: "Quick Scan",
      btn_custom_scan: "Scan folder or file",
      btn_scan_go: "Scan",
      btn_hide: "Hide",
      mode_balanced: "Balanced",
      mode_balanced_desc: "Everyday · low resource use",
      mode_gaming: "Gaming Mode",
      mode_gaming_desc: "Silent · zero interruptions",
      mode_strict: "Strict",
      mode_strict_desc: "Maximum deep protection",
      mode_battery: "Battery Saver",
      mode_battery_desc: "Optimized for laptops",
      metric_ram_label: "Memory usage",
      metric_ram_hint: "Lightweight background footprint",
      metric_disk_label: "Disk space",
      metric_auto_label: "Automatic protection",
      recent_title: "Recent activity",
      recent_all: "View full history",
      q_title: "Quarantined Files",
      q_desc: "Harmful files are automatically encrypted and isolated here so they cannot harm your device.",
      q_show_all: "Show past items",
      alerts_title: "System security notices",
      alerts_desc: "Suspicious behaviors detected automatically.",
      history_title: "Scan history",
      history_desc: "Latest files checked automatically or manually by Aegis.",
      btn_clean_history: "Clear history",
      diag_title: "Verify antivirus health",
      diag_desc: "Runs a safe in-memory self-test (never touching your files) to verify detection, encryption, and storage.",
      btn_run_selftest: "Run health check",
      set_prot_title: "Automatic protection",
      set_rt_title: "Real-time protection",
      set_rt_desc: "Automatically checks new files arriving in your folders.",
      set_aq_title: "Isolate threats automatically",
      set_aq_desc: "Moves malicious files to Quarantine immediately without interrupting you.",
      set_desktop_title: "Appearance & desktop",
      set_theme_title: "Theme & language",
      set_theme_desc: "Choose how the interface looks and speaks.",
      set_notif_title: "Desktop notifications",
      set_notif_desc: "Shows a subtle alert when a threat is blocked (muted in Gaming Mode).",
      set_autostart_title: "Launch at sign-in",
      set_autostart_desc: "Starts protection automatically when you log into your device.",
      sched_title: "Scheduled automatic scans",
      sched_desc: "Periodically sweeps your folders without slowing down your work.",
      btn_run_now: "Run now",
      sched_periodic_title: "Periodic automatic checks",
      btn_save_schedule: "Save schedule",
      folders_title: "Automatically protected folders",
      folders_desc: "Aegis watches these folders in real time and includes them in Quick Scan.",
      btn_add_folder: "Add folder",
      res_title: "Memory & disk usage",
      res_desc: "Aegis automatically trims old history to keep memory and disk tiny.",
      btn_compact: "Free space now",
      adv_summary: "Advanced options (for technical users)",
    },
  };

  function applyThemeAndLanguage(prefs) {
    if (!prefs) return;
    document.documentElement.setAttribute("data-theme", prefs.theme || "system");
    currentLang = prefs.language === "en" ? "en" : "es";
    document.documentElement.setAttribute("lang", currentLang);
    const dict = I18N[currentLang] || I18N.es;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key]) el.textContent = dict[key];
    });
  }

  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (method !== "GET") {
      headers["X-Aegis-Token"] = SESSION_TOKEN;
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await resp.json().catch(() => ({ error: "No se pudo leer la respuesta" }));
    if (!resp.ok) {
      throw new Error(data.error || `Error (${resp.status})`);
    }
    return data;
  }

  function toast(message, kind = "info") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function basename(path) {
    if (!path) return "Archivo";
    const cleaned = path.replace(/[\\/]+$/, "");
    const idx = Math.max(cleaned.lastIndexOf("/"), cleaned.lastIndexOf("\\"));
    return idx >= 0 ? cleaned.slice(idx + 1) : cleaned;
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined) return "Ligero";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatDate(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString("es", {
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function makeBadge(text, kind) {
    const span = document.createElement("span");
    span.className = `badge badge-${kind}`;
    span.textContent = text;
    return span;
  }

  function verdictInfo(verdict) {
    if (verdict === "malicious") return { label: "Amenaza", kind: "danger" };
    if (verdict === "suspicious") return { label: "Sospechoso", kind: "warn" };
    return { label: "Seguro", kind: "ok" };
  }

  function statusInfo(status) {
    if (status === "quarantined") return { label: "Aislado", kind: "warn" };
    if (status === "restored") return { label: "Restaurado", kind: "ok" };
    return { label: "Eliminado", kind: "neutral" };
  }

  function makeEmpty(text) {
    const div = document.createElement("div");
    div.className = "empty-state";
    div.textContent = text;
    return div;
  }

  function switchView(name) {
    currentView = name;
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === name);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === `view-${name}`);
    });

    if (name === "home") refreshHome();
    if (name === "quarantine") loadQuarantine();
    if (name === "activity") loadActivity();
    if (name === "settings") loadSettings();
  }

  // ---------------- HOME / PROTECCIÓN ----------------
  function applyProtectionVisuals(ov) {
    const p = ov.protection;
    const r = ov.resources;
    const prefs = ov.preferences;
    const power = ov.power;
    const activeQ = ov.quarantine.active || 0;

    if (prefs) {
      applyThemeAndLanguage(prefs);
      document.getElementById("welcome-banner").classList.toggle("hidden", !!prefs.onboarding_completed);
      document.querySelectorAll(".mode-card").forEach((card) => {
        card.classList.toggle("active", card.dataset.mode === prefs.mode);
      });
    }

    if (power && power.battery_percent !== null && power.battery_percent !== undefined) {
      const pill = document.getElementById("battery-pill");
      pill.textContent = `${power.battery_percent}%`;
      pill.classList.remove("hidden");
    }

    document.getElementById("footer-version").textContent = `v${ov.version}`;

    // Header badge & live status
    const qBadge = document.getElementById("nav-quarantine-badge");
    qBadge.textContent = String(activeQ);
    qBadge.classList.toggle("hidden", activeQ === 0);

    const brandIcon = document.querySelector(".brand-icon");
    const headerDot = document.getElementById("header-dot");
    const headerText = document.getElementById("header-state-text");
    brandIcon.classList.toggle("paused", !p.enabled);
    headerDot.classList.toggle("paused", !p.enabled);
    headerText.textContent = p.enabled ? "Protección activa" : "Protección pausada";

    // Hero card
    const hero = document.getElementById("hero-card");
    const title = document.getElementById("hero-title");
    const subtitle = document.getElementById("hero-subtitle");
    const lastEvent = document.getElementById("hero-last-event");
    const mark = document.getElementById("hero-shield-mark");

    hero.classList.remove("protected", "paused", "alert");
    const isEn = currentLang === "en";
    if (!p.enabled) {
      hero.classList.add("paused");
      title.textContent = isEn ? "Automatic protection is paused" : "La protección automática está pausada";
      subtitle.textContent = p.paused_until
        ? isEn
          ? `Paused temporarily · will auto-resume at ${formatDate(p.paused_until)}.`
          : `En pausa temporal · se reactivará automáticamente el ${formatDate(p.paused_until)}.`
        : isEn
        ? "Turn it on so Aegis checks your files automatically in the background."
        : "Actívala para que Aegis revise tus archivos automáticamente en segundo plano.";
      mark.setAttribute("d", "M26 24V40M38 24V40");
    } else if (activeQ > 0) {
      hero.classList.add("protected");
      title.textContent = isEn ? "Your device is protected" : "Tu equipo está protegido";
      subtitle.textContent = isEn
        ? `${activeQ} harmful file(s) safely isolated in Quarantine.`
        : activeQ === 1
        ? "Se aisló 1 archivo peligroso en Cuarentena para mantener tu equipo seguro."
        : `Se aislaron ${activeQ} archivos peligrosos en Cuarentena para mantener tu equipo seguro.`;
      mark.setAttribute("d", "M23 32.5L29 38.5L42 25.5");
    } else {
      hero.classList.add("protected");
      title.textContent = isEn ? "Your device is protected" : "Tu equipo está protegido";
      subtitle.textContent = isEn
        ? "Automatic protection checks new files in the background without slowing down your PC."
        : "La protección automática revisa tus archivos nuevos en segundo plano sin ralentizar tu equipo.";
      mark.setAttribute("d", "M23 32.5L29 38.5L42 25.5");
    }

    document.getElementById("btn-pause-15m").classList.toggle("hidden", !p.enabled);

    if (p.last_event_summary) {
      lastEvent.textContent = p.last_event_summary;
      lastEvent.classList.remove("hidden");
    } else {
      lastEvent.classList.add("hidden");
    }

    document.getElementById("home-protect-toggle").checked = p.enabled;
    document.getElementById("home-protect-label").textContent = p.enabled ? "Activa" : "Pausada";

    document.getElementById("hero-last-check").textContent = p.last_check_at
      ? `Última revisión: ${formatDate(p.last_check_at)}`
      : "Listo para revisar";

    // Low-footprint metrics
    document.getElementById("metric-ram").textContent = formatBytes(r.ram_rss_bytes);
    document.getElementById("metric-disk").textContent = formatBytes(r.disk_vault_bytes);
    document.getElementById("metric-disk-hint").textContent =
      activeQ > 0 ? `Incluye ${activeQ} en cuarentena` : "Historial y base local";

    const folderCount = p.watched_dirs.length;
    document.getElementById("metric-folders").textContent =
      folderCount === 1 ? "1 carpeta" : `${folderCount} carpetas`;
    const schedTag =
      ov.schedule && ov.schedule.enabled
        ? ov.schedule.frequency === "weekly"
          ? " · Análisis semanal"
          : ov.schedule.frequency === "hourly"
          ? " · Análisis cada hora"
          : " · Análisis diario"
        : "";
    document.getElementById("metric-auto-stats").textContent =
      p.threats_blocked_auto > 0
        ? `${p.files_checked_auto} revisados · ${p.threats_blocked_auto} bloqueadas`
        : p.files_checked_auto > 0
        ? `${p.files_checked_auto} revisados automáticamente${schedTag}`
        : p.enabled
        ? `Vigilando archivos nuevos${schedTag}`
        : "En pausa";
  }

  async function refreshHome() {
    try {
      const [ov, tel] = await Promise.all([
        api("GET", "/api/overview"),
        api("GET", "/api/telemetry?limit=5"),
      ]);
      lastOverview = ov;
      applyProtectionVisuals(ov);

      const recentList = document.getElementById("home-recent-list");
      clearEl(recentList);
      if (!tel.events.length) {
        recentList.appendChild(
          makeEmpty("Todo tranquilo. Aquí aparecerán los archivos revisados o bloqueados automáticamente.")
        );
      } else {
        for (const ev of tel.events) {
          recentList.appendChild(buildActivityRow(ev));
        }
      }
    } catch (err) {
      toast(`No se pudo actualizar el estado: ${err.message}`, "error");
    }
  }

  function buildActivityRow(ev) {
    const item = document.createElement("div");
    item.className = "list-item";

    const main = document.createElement("div");
    main.className = "list-main";
    const title = document.createElement("div");
    title.className = "list-title";
    title.textContent = basename(ev.target);
    const sub = document.createElement("div");
    sub.className = "list-sub";
    sub.textContent = `${ev.target} · ${formatDate(ev.recorded_at)}`;
    main.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "list-actions";
    const v = verdictInfo(ev.verdict);
    actions.appendChild(makeBadge(v.label, v.kind));

    item.append(main, actions);
    return item;
  }

  function renderScanFeedback(titleText, data) {
    const card = document.getElementById("scan-feedback-card");
    const titleEl = document.getElementById("scan-feedback-title");
    const summaryEl = document.getElementById("scan-feedback-summary");
    const listEl = document.getElementById("scan-feedback-list");

    const s = data.summary;
    const isolatedCount = (data.quarantined || []).length;
    const secs = (s.duration_ms / 1000).toFixed(2);

    titleEl.textContent = titleText;
    if (s.malicious_count > 0) {
      summaryEl.textContent =
        isolatedCount > 0
          ? `Revisamos ${s.files_scanned} archivo(s) en ${secs} s. Encontramos ${s.malicious_count} amenaza(s) y aislamos ${isolatedCount} automáticamente en Cuarentena.`
          : `Revisamos ${s.files_scanned} archivo(s) en ${secs} s y encontramos ${s.malicious_count} amenaza(s).`;
    } else if (s.suspicious_count > 0) {
      summaryEl.textContent = `Revisamos ${s.files_scanned} archivo(s) en ${secs} s. Encontramos ${s.suspicious_count} archivo(s) sospechoso(s) para revisar.`;
    } else if (s.files_scanned === 0) {
      summaryEl.textContent = "No había archivos pendientes en las carpetas seleccionadas. Todo está en orden.";
    } else {
      summaryEl.textContent = `Todo limpio: revisamos ${s.files_scanned} archivo(s) en ${secs} s sin detectar amenazas.`;
    }

    clearEl(listEl);
    const flagged = (s.reports || []).filter((r) => r.verdict !== "clean");
    const quarantinedPaths = new Set((data.quarantined || []).map((q) => q.original_path));

    if (!flagged.length) {
      listEl.appendChild(makeEmpty("No se encontró ninguna amenaza."));
    } else {
      for (const rep of flagged) {
        const item = document.createElement("div");
        item.className = "list-item";

        const main = document.createElement("div");
        main.className = "list-main";
        const t = document.createElement("div");
        t.className = "list-title";
        t.textContent = basename(rep.target);
        const sub = document.createElement("div");
        sub.className = "list-sub";
        const alreadyIsolated =
          quarantinedPaths.has(rep.target) ||
          (data.quarantined || []).some((q) => basename(q.original_path) === basename(rep.target));
        sub.textContent = alreadyIsolated
          ? "Aislado automáticamente en Cuarentena"
          : rep.target;
        main.append(t, sub);

        const actions = document.createElement("div");
        actions.className = "list-actions";
        const v = verdictInfo(rep.verdict);
        actions.appendChild(makeBadge(alreadyIsolated ? "Aislado" : v.label, alreadyIsolated ? "warn" : v.kind));

        if (!alreadyIsolated) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-danger btn-sm";
          btn.textContent = "Aislar";
          btn.addEventListener("click", async () => {
            try {
              await api("POST", "/api/quarantine/file", { path: rep.target });
              btn.disabled = true;
              btn.textContent = "Aislado";
              toast("Archivo aislado de forma segura en Cuarentena", "success");
              refreshHome();
            } catch (err) {
              toast(`No se pudo aislar: ${err.message}`, "error");
            }
          });
          actions.appendChild(btn);
        }

        item.append(main, actions);
        listEl.appendChild(item);
      }
    }

    card.classList.remove("hidden");
  }

  async function toggleProtection(enabled) {
    try {
      await api("POST", "/api/protection", { enabled });
      toast(
        enabled ? "Protección automática activada" : "Protección automática pausada",
        enabled ? "success" : "info"
      );
      await refreshHome();
      if (currentView === "settings") await loadSettings();
    } catch (err) {
      toast(`No se pudo cambiar la protección: ${err.message}`, "error");
    }
  }

  document.getElementById("home-protect-toggle").addEventListener("change", (e) => {
    toggleProtection(e.target.checked);
  });

  document.getElementById("btn-quick-scan").addEventListener("click", async () => {
    const btn = document.getElementById("btn-quick-scan");
    btn.disabled = true;
    btn.textContent = "Analizando…";
    try {
      const data = await api("POST", "/api/scan/quick", {});
      renderScanFeedback("Análisis rápido completado", data);
      await refreshHome();
      toast(
        data.summary.malicious_count > 0
          ? "Se aislaron amenazas detectadas"
          : "Análisis rápido finalizado sin amenazas",
        data.summary.malicious_count > 0 ? "error" : "success"
      );
    } catch (err) {
      toast(`Error en el análisis rápido: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Análisis rápido";
    }
  });

  document.getElementById("btn-toggle-custom-scan").addEventListener("click", () => {
    const form = document.getElementById("custom-scan-form");
    form.classList.toggle("hidden");
    if (!form.classList.contains("hidden")) {
      document.getElementById("custom-scan-path").focus();
    }
  });

  document.getElementById("custom-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = document.getElementById("custom-scan-path").value.trim();
    const btn = document.getElementById("btn-custom-scan-submit");
    const autoQuarantine = lastOverview ? lastOverview.protection.auto_quarantine : true;
    btn.disabled = true;
    btn.textContent = "Analizando…";
    try {
      const data = await api("POST", "/api/scan", {
        target,
        auto_quarantine: autoQuarantine,
      });
      renderScanFeedback(`Análisis de ${basename(target)}`, data);
      await refreshHome();
    } catch (err) {
      toast(`No se pudo analizar esa ruta: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Analizar";
    }
  });

  document.getElementById("btn-close-scan-feedback").addEventListener("click", () => {
    document.getElementById("scan-feedback-card").classList.add("hidden");
  });

  // ---------------- CUARENTENA ----------------
  async function loadQuarantine() {
    const showAll = document.getElementById("quarantine-show-all").checked;
    const list = document.getElementById("quarantine-list");
    try {
      const data = await api("GET", `/api/quarantine?all=${showAll ? "true" : "false"}`);
      clearEl(list);
      if (!data.entries.length) {
        list.appendChild(makeEmpty("No hay archivos en cuarentena. Tu equipo está limpio."));
        return;
      }

      for (const entry of data.entries) {
        const item = document.createElement("div");
        item.className = "list-item";

        const main = document.createElement("div");
        main.className = "list-main";
        const title = document.createElement("div");
        title.className = "list-title";
        title.textContent = basename(entry.original_path);
        const sub = document.createElement("div");
        sub.className = "list-sub";
        sub.textContent = `${entry.original_path} · ${formatDate(entry.quarantined_at)}`;
        main.append(title, sub);

        const actions = document.createElement("div");
        actions.className = "list-actions";
        const st = statusInfo(entry.status);
        actions.appendChild(makeBadge(st.label, st.kind));

        if (entry.status === "quarantined") {
          const btnRestore = document.createElement("button");
          btnRestore.type = "button";
          btnRestore.className = "btn btn-secondary btn-sm";
          btnRestore.textContent = "Restaurar";
          btnRestore.addEventListener("click", () => openRestoreModal(entry));

          const btnDel = document.createElement("button");
          btnDel.type = "button";
          btnDel.className = "btn btn-danger btn-sm";
          btnDel.textContent = "Eliminar";
          btnDel.addEventListener("click", async () => {
            if (!window.confirm(`¿Eliminar permanentemente "${basename(entry.original_path)}"?`)) {
              return;
            }
            try {
              await api("DELETE", `/api/quarantine/${encodeURIComponent(entry.id)}`);
              toast("Archivo eliminado de forma definitiva", "success");
              loadQuarantine();
              refreshHome();
            } catch (err) {
              toast(`No se pudo eliminar: ${err.message}`, "error");
            }
          });
          actions.append(btnRestore, btnDel);
        }

        item.append(main, actions);
        list.appendChild(item);
      }
    } catch (err) {
      toast(`No se pudo cargar la cuarentena: ${err.message}`, "error");
    }
  }

  function openRestoreModal(entry) {
    document.getElementById("restore-id").value = entry.id;
    document.getElementById("restore-info").textContent =
      `Archivo: ${basename(entry.original_path)} (${entry.original_path})`;
    document.getElementById("restore-dest").value = "";
    document.getElementById("restore-force").checked = false;
    document.getElementById("restore-modal").classList.remove("hidden");
  }

  document.getElementById("btn-cancel-restore").addEventListener("click", () => {
    document.getElementById("restore-modal").classList.add("hidden");
  });

  document.getElementById("restore-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = document.getElementById("restore-id").value;
    const destination = document.getElementById("restore-dest").value.trim() || null;
    const force = document.getElementById("restore-force").checked;
    try {
      const res = await api("POST", `/api/quarantine/${encodeURIComponent(id)}/restore`, {
        destination,
        force,
      });
      document.getElementById("restore-modal").classList.add("hidden");
      toast(`Archivo restaurado en ${res.restored_path}`, "success");
      loadQuarantine();
      refreshHome();
    } catch (err) {
      toast(`No se pudo restaurar: ${err.message}`, "error");
    }
  });

  document.getElementById("quarantine-show-all").addEventListener("change", loadQuarantine);

  // ---------------- HISTORIAL ----------------
  async function loadActivity() {
    const verdict = document.getElementById("activity-filter").value;
    const params = new URLSearchParams({ limit: "60" });
    if (verdict) params.set("verdict", verdict);

    try {
      const [telData, alertData] = await Promise.all([
        api("GET", `/api/telemetry?${params.toString()}`),
        api("GET", "/api/alerts?limit=20"),
      ]);

      const alertsCard = document.getElementById("alerts-card");
      const alertsList = document.getElementById("alerts-list");
      clearEl(alertsList);
      if (alertData.alerts.length) {
        alertsCard.classList.remove("hidden");
        for (const al of alertData.alerts) {
          const item = document.createElement("div");
          item.className = "list-item";
          const main = document.createElement("div");
          main.className = "list-main";
          const t = document.createElement("div");
          t.className = "list-title";
          t.textContent = al.title;
          const sub = document.createElement("div");
          sub.className = "list-sub";
          sub.textContent = `Programa: ${al.comm} · ${formatDate(al.observed_at)}`;
          main.append(t, sub);
          const actions = document.createElement("div");
          actions.className = "list-actions";
          actions.appendChild(
            makeBadge(
              al.severity === "critical" || al.severity === "high" ? "Importante" : "Aviso",
              al.severity === "critical" || al.severity === "high" ? "danger" : "warn"
            )
          );
          item.append(main, actions);
          alertsList.appendChild(item);
        }
      } else {
        alertsCard.classList.add("hidden");
      }

      const list = document.getElementById("activity-list");
      clearEl(list);
      if (!telData.events.length) {
        list.appendChild(makeEmpty("No hay actividad registrada para este filtro."));
      } else {
        for (const ev of telData.events) {
          list.appendChild(buildActivityRow(ev));
        }
      }
    } catch (err) {
      toast(`Error cargando historial: ${err.message}`, "error");
    }
  }

  document.getElementById("activity-filter").addEventListener("change", loadActivity);
  document.getElementById("btn-clean-history").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/maintenance/compact", {
        keep_telemetry: 20,
        keep_alerts: 20,
        prune_archived: true,
      });
      toast(
        `Historial limpiado. Espacio actual: ${formatBytes(res.resources.disk_vault_bytes)}`,
        "success"
      );
      loadActivity();
      refreshHome();
    } catch (err) {
      toast(`No se pudo limpiar el historial: ${err.message}`, "error");
    }
  });

  // ---------------- AJUSTES ----------------
  async function loadSettings() {
    try {
      const [ov, rulesData, hashesData] = await Promise.all([
        api("GET", "/api/overview"),
        api("GET", "/api/rules"),
        api("GET", "/api/hashes"),
      ]);
      lastOverview = ov;
      applyProtectionVisuals(ov);

      document.getElementById("setting-protect-toggle").checked = ov.protection.enabled;
      document.getElementById("setting-quarantine-toggle").checked = ov.protection.auto_quarantine;

      if (ov.preferences) {
        document.getElementById("pref-theme-select").value = ov.preferences.theme || "system";
        document.getElementById("pref-lang-select").value = ov.preferences.language || "es";
        document.getElementById("pref-notif-toggle").checked = !!ov.preferences.desktop_notifications;
        document.getElementById("pref-autostart-toggle").checked = !!ov.preferences.autostart_enabled;
      }

      if (ov.schedule) {
        const sc = ov.schedule;
        document.getElementById("setting-schedule-toggle").checked = sc.enabled;
        if (sc.frequency !== "off") {
          document.getElementById("schedule-freq-select").value = sc.frequency;
        }
        document.getElementById("schedule-hour-input").value = String(sc.hour_utc);
        const desc = sc.enabled && sc.next_run_at
          ? `Próxima revisión: ${formatDate(sc.next_run_at)}${sc.last_run_at ? ` · Última: ${formatDate(sc.last_run_at)}` : ""}`
          : "Revisiones periódicas desactivadas.";
        document.getElementById("schedule-status-desc").textContent = desc;
      }

      const folderList = document.getElementById("watched-folders-list");
      clearEl(folderList);
      if (!ov.protection.watched_dirs.length) {
        folderList.appendChild(
          makeEmpty("Añade al menos una carpeta (por ejemplo Descargas) para protegerla automáticamente.")
        );
      } else {
        for (const dir of ov.protection.watched_dirs) {
          const item = document.createElement("div");
          item.className = "list-item";
          const main = document.createElement("div");
          main.className = "list-main";
          const title = document.createElement("div");
          title.className = "list-title";
          title.textContent = basename(dir);
          const sub = document.createElement("div");
          sub.className = "list-sub";
          sub.textContent = dir;
          main.append(title, sub);

          const actions = document.createElement("div");
          actions.className = "list-actions";
          const btnRem = document.createElement("button");
          btnRem.type = "button";
          btnRem.className = "btn btn-secondary btn-sm";
          btnRem.textContent = "Quitar";
          btnRem.addEventListener("click", async () => {
            try {
              await api("POST", "/api/protection/folders", { action: "remove", path: dir });
              toast("Carpeta quitada de la vigilancia automática", "info");
              loadSettings();
            } catch (err) {
              toast(`No se pudo quitar la carpeta: ${err.message}`, "error");
            }
          });
          actions.appendChild(btnRem);
          item.append(main, actions);
          folderList.appendChild(item);
        }
      }

      const r = ov.resources;
      document.getElementById("settings-resource-summary").textContent =
        `Memoria RAM actual: ${formatBytes(r.ram_rss_bytes)} · Espacio en disco: ${formatBytes(r.disk_vault_bytes)} · Límite ligero por archivo: ${formatBytes(r.max_file_size_bytes)}`;

      // Advanced accordion details
      document.getElementById("adv-rules-meta").textContent =
        `${rulesData.rules_loaded} reglas activas en ${rulesData.file_count} archivo(s)`;

      const hashesList = document.getElementById("hashes-list");
      clearEl(hashesList);
      if (!hashesData.entries.length) {
        hashesList.appendChild(makeEmpty("Sin exclusiones ni bloqueos manuales."));
      } else {
        for (const h of hashesData.entries) {
          const item = document.createElement("div");
          item.className = "list-item";
          const main = document.createElement("div");
          main.className = "list-main";
          const title = document.createElement("div");
          title.className = "list-title";
          title.textContent = h.label || "Regla manual";
          const sub = document.createElement("div");
          sub.className = "list-sub mono";
          sub.textContent = `${h.hash_hex.slice(0, 24)}…`;
          main.append(title, sub);

          const actions = document.createElement("div");
          actions.className = "list-actions";
          actions.appendChild(
            makeBadge(h.classification === "allow" ? "Permitido" : "Bloqueado", h.classification === "allow" ? "ok" : "danger")
          );
          const btnDel = document.createElement("button");
          btnDel.type = "button";
          btnDel.className = "btn btn-secondary btn-sm";
          btnDel.textContent = "Quitar";
          btnDel.addEventListener("click", async () => {
            try {
              await api("DELETE", `/api/hashes/${encodeURIComponent(h.hash_hex)}`);
              toast("Regla eliminada", "info");
              loadSettings();
            } catch (err) {
              toast(`Error: ${err.message}`, "error");
            }
          });
          actions.appendChild(btnDel);
          item.append(main, actions);
          hashesList.appendChild(item);
        }
      }
    } catch (err) {
      toast(`No se pudieron cargar los ajustes: ${err.message}`, "error");
    }
  }

  document.getElementById("setting-protect-toggle").addEventListener("change", (e) => {
    toggleProtection(e.target.checked);
  });

  document.getElementById("setting-quarantine-toggle").addEventListener("change", async (e) => {
    try {
      await api("POST", "/api/protection", { auto_quarantine: e.target.checked });
      toast(
        e.target.checked
          ? "Las amenazas se aislarán automáticamente"
          : "Se avisará antes de aislar amenazas",
        "info"
      );
      refreshHome();
    } catch (err) {
      toast(`Error actualizando ajuste: ${err.message}`, "error");
    }
  });

  document.getElementById("add-folder-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("add-folder-input");
    const path = input.value.trim();
    try {
      await api("POST", "/api/protection/folders", { action: "add", path });
      input.value = "";
      toast("Carpeta añadida a la protección automática", "success");
      loadSettings();
    } catch (err) {
      toast(`No se pudo añadir la carpeta: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-compact-now").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/maintenance/compact", {
        keep_telemetry: 50,
        keep_alerts: 50,
        prune_archived: true,
      });
      toast(
        `Memoria y espacio optimizados (RAM: ${formatBytes(res.resources.ram_rss_bytes)}, Disco: ${formatBytes(res.resources.disk_vault_bytes)})`,
        "success"
      );
      loadSettings();
    } catch (err) {
      toast(`No se pudo liberar espacio: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-reload-rules").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/rules/reload", {});
      toast(`Definiciones recargadas (${res.rules_loaded} reglas activas)`, "success");
      loadSettings();
    } catch (err) {
      toast(`Error recargando definiciones: ${err.message}`, "error");
    }
  });

  document.getElementById("setting-schedule-toggle").addEventListener("change", async (e) => {
    try {
      const freq = document.getElementById("schedule-freq-select").value;
      await api("POST", "/api/schedule", {
        enabled: e.target.checked,
        frequency: e.target.checked ? freq : "off",
      });
      toast(
        e.target.checked ? "Análisis automático programado activado" : "Análisis programado pausado",
        "info"
      );
      loadSettings();
    } catch (err) {
      toast(`No se pudo actualizar la programación: ${err.message}`, "error");
    }
  });

  document.getElementById("schedule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const frequency = document.getElementById("schedule-freq-select").value;
      const hourUtc = parseInt(document.getElementById("schedule-hour-input").value, 10);
      await api("POST", "/api/schedule", {
        enabled: true,
        frequency,
        hour_utc: Number.isNaN(hourUtc) ? 3 : hourUtc,
      });
      toast("Horario de análisis automático guardado", "success");
      loadSettings();
    } catch (err) {
      toast(`No se pudo guardar el horario: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-run-schedule-now").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-schedule-now");
    btn.disabled = true;
    btn.textContent = "Revisando…";
    try {
      const res = await api("POST", "/api/schedule/run", {});
      toast(res.sweep.message, res.sweep.malicious_count > 0 ? "error" : "success");
      loadSettings();
    } catch (err) {
      toast(`Error en análisis programado: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Ejecutar ahora";
    }
  });

  document.getElementById("signed-update-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const source = document.getElementById("update-source-input").value.trim();
    const pubkey = document.getElementById("update-pubkey-input").value.trim();
    const resultEl = document.getElementById("signed-update-result");
    const btn = document.getElementById("btn-apply-signed-update");
    btn.disabled = true;
    btn.textContent = "Verificando…";
    try {
      const body =
        source.startsWith("https://") || source.startsWith("http://")
          ? { feed_url: source, public_key_hex: pubkey }
          : { bundle_path: source, public_key_hex: pubkey };
      const res = await api("POST", "/api/rules/update", body);
      resultEl.textContent = `Firmas actualizadas a ${res.feed_version} (${res.rules_loaded} reglas activas).`;
      resultEl.classList.remove("hidden");
      toast(`Firmas actualizadas (${res.feed_version})`, "success");
      loadSettings();
    } catch (err) {
      resultEl.textContent = `Actualización rechazada: ${err.message}`;
      resultEl.classList.remove("hidden");
      toast(`Error actualizando firmas: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Actualizar firmas";
    }
  });

  document.getElementById("hash-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/api/hashes", {
        hash_hex: document.getElementById("hash-hex-input").value.trim(),
        algorithm: "sha256",
        classification: document.getElementById("hash-class-input").value,
        label: document.getElementById("hash-label-input").value.trim(),
      });
      document.getElementById("hash-hex-input").value = "";
      document.getElementById("hash-label-input").value = "";
      toast("Regla guardada", "success");
      loadSettings();
    } catch (err) {
      toast(`Error guardando regla: ${err.message}`, "error");
    }
  });

  document.getElementById("forensic-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const outputPath = document.getElementById("forensic-output-path").value.trim();
    const resultEl = document.getElementById("forensic-result");
    try {
      const res = await api("POST", "/api/forensic/export", { output_path: outputPath, limit: 200 });
      resultEl.textContent = `Informe cifrado guardado en ${res.output_path} (${formatBytes(res.ciphertext_bytes)}).`;
      resultEl.classList.remove("hidden");
      toast("Informe de diagnóstico exportado", "success");
    } catch (err) {
      toast(`Error exportando informe: ${err.message}`, "error");
    }
  });

  // Navegación y nuevos controles v1.2.0
  document.getElementById("btn-dismiss-welcome").addEventListener("click", async () => {
    try {
      await api("POST", "/api/preferences", { onboarding_completed: true });
      document.getElementById("welcome-banner").classList.add("hidden");
    } catch (err) {
      toast(`Error: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-pause-15m").addEventListener("click", async () => {
    try {
      await api("POST", "/api/protection/pause", { minutes: 15 });
      toast(
        currentLang === "en"
          ? "Protection paused for 15 minutes (will resume automatically)"
          : "Protección pausada 15 minutos (se reactivará sola)",
        "info"
      );
      await refreshHome();
    } catch (err) {
      toast(`Error: ${err.message}`, "error");
    }
  });

  document.getElementById("mode-strip").addEventListener("click", async (e) => {
    const card = e.target.closest(".mode-card");
    if (!card) return;
    const mode = card.dataset.mode;
    try {
      await api("POST", "/api/preferences", { mode, onboarding_completed: true });
      toast(
        currentLang === "en" ? `Mode updated` : `Modo de protección actualizado`,
        "success"
      );
      await refreshHome();
    } catch (err) {
      toast(`Error cambiando modo: ${err.message}`, "error");
    }
  });

  document.getElementById("pref-theme-select").addEventListener("change", async (e) => {
    try {
      const res = await api("POST", "/api/preferences", { theme: e.target.value });
      applyThemeAndLanguage(res.preferences);
    } catch (err) {
      toast(`Error: ${err.message}`, "error");
    }
  });

  document.getElementById("pref-lang-select").addEventListener("change", async (e) => {
    try {
      const res = await api("POST", "/api/preferences", { language: e.target.value });
      applyThemeAndLanguage(res.preferences);
      await refreshHome();
    } catch (err) {
      toast(`Error: ${err.message}`, "error");
    }
  });

  document.getElementById("pref-notif-toggle").addEventListener("change", async (e) => {
    try {
      await api("POST", "/api/preferences", { desktop_notifications: e.target.checked });
      toast("Preferencia de notificaciones guardada", "info");
    } catch (err) {
      toast(`Error: ${err.message}`, "error");
    }
  });

  document.getElementById("pref-autostart-toggle").addEventListener("change", async (e) => {
    try {
      await api("POST", "/api/preferences", { autostart_enabled: e.target.checked });
      toast(
        e.target.checked
          ? "Aegis se iniciará automáticamente con tu sesión"
          : "Inicio automático desactivado",
        "success"
      );
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(`No se pudo configurar el inicio automático: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-run-selftest").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-selftest");
    const summaryEl = document.getElementById("selftest-summary");
    const listEl = document.getElementById("selftest-list");
    btn.disabled = true;
    btn.textContent = currentLang === "en" ? "Checking…" : "Comprobando…";
    try {
      const report = await api("POST", "/api/diagnostics/selftest", {});
      summaryEl.textContent = report.passed
        ? currentLang === "en"
          ? `All good: ${report.checks_passed}/${report.checks_total} health checks passed in ${report.duration_ms} ms.`
          : `Todo funciona correctamente: ${report.checks_passed}/${report.checks_total} comprobaciones superadas en ${report.duration_ms} ms.`
        : `Atención: ${report.checks_passed}/${report.checks_total} comprobaciones superadas.`;
      summaryEl.classList.remove("hidden");

      clearEl(listEl);
      for (const chk of report.checks) {
        const item = document.createElement("div");
        item.className = "list-item";
        const main = document.createElement("div");
        main.className = "list-main";
        const t = document.createElement("div");
        t.className = "list-title";
        t.textContent = chk.title;
        const sub = document.createElement("div");
        sub.className = "list-sub";
        sub.textContent = chk.detail;
        main.append(t, sub);
        const act = document.createElement("div");
        act.className = "list-actions";
        act.appendChild(makeBadge(chk.passed ? "OK" : "Error", chk.passed ? "ok" : "danger"));
        item.append(main, act);
        listEl.appendChild(item);
      }
      listEl.classList.remove("hidden");
      toast(
        report.passed ? "Autodiagnóstico completado con éxito" : "Algunas comprobaciones requieren atención",
        report.passed ? "success" : "error"
      );
    } catch (err) {
      toast(`Error en autodiagnóstico: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = I18N[currentLang].btn_run_selftest;
    }
  });

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  // Actualización ligera solo mientras la pestaña está visible (bajo consumo de CPU/RAM)
  setInterval(() => {
    if (!document.hidden && currentView === "home") {
      refreshHome();
    }
  }, 5000);

  refreshHome();
})();
