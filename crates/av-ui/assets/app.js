"use strict";

(function () {
  const tokenMeta = document.querySelector('meta[name="aegis-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  let currentView = "home";
  let lastOverview = null;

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
    const activeQ = ov.quarantine.active || 0;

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
    if (!p.enabled) {
      hero.classList.add("paused");
      title.textContent = "La protección automática está pausada";
      subtitle.textContent = "Actívala para que Aegis revise tus archivos automáticamente en segundo plano.";
      mark.setAttribute("d", "M26 24V40M38 24V40");
    } else if (activeQ > 0) {
      hero.classList.add("protected");
      title.textContent = "Tu equipo está protegido";
      subtitle.textContent =
        activeQ === 1
          ? "Se aisló 1 archivo peligroso en Cuarentena para mantener tu equipo seguro."
          : `Se aislaron ${activeQ} archivos peligrosos en Cuarentena para mantener tu equipo seguro.`;
      mark.setAttribute("d", "M23 32.5L29 38.5L42 25.5");
    } else {
      hero.classList.add("protected");
      title.textContent = "Tu equipo está protegido";
      subtitle.textContent =
        "La protección automática revisa tus archivos nuevos en segundo plano sin ralentizar tu equipo.";
      mark.setAttribute("d", "M23 32.5L29 38.5L42 25.5");
    }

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

  // Navegación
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
