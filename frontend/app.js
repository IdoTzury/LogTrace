(() => {
  const $ = (id) => document.getElementById(id);

  const ALLOWED_SEVERITY = new Set(["Info", "Warning", "Critical"]);
  const ALLOWED_RISK = new Set(["Low", "Medium", "High", "Critical"]);

  const dropzone = $("dropzone");
  const fileInput = $("fileInput");
  const fileName = $("fileName");
  const logText = $("logText");
  const statusEl = $("status");
  const analyzeBtn = $("analyzeBtn");
  const results = $("results");
  const timeline = $("timeline");

  let selectedFile = null;
  let lastResult = null;

  function setStatus(message, isError = false) {
    statusEl.textContent = message || "";
    statusEl.classList.toggle("error", Boolean(isError));
  }

  function plural(count, noun) {
    return `${count.toLocaleString("en")} ${noun}${count === 1 ? "" : "s"}`;
  }

  function clearFileSelection() {
    selectedFile = null;
    fileInput.value = "";
    fileName.textContent = "";
    fileName.classList.add("hidden");
  }

  // A file and pasted text are alternatives: choosing one clears the other.
  function selectFile(file) {
    logText.value = "";
    selectedFile = file;
    fileName.textContent = displayName(file.name);
    fileName.classList.remove("hidden");
    setStatus(`File selected: ${displayName(file.name)}`);
  }

  function safeToken(value, allowed, fallback) {
    const v = String(value || "").trim();
    return allowed.has(v) ? v : fallback;
  }

  function displayName(name) {
    // Avoid path segments / control characters in UI status text.
    return String(name || "upload.log").replace(/[^\w.\- ()[\]]+/g, "_").slice(0, 120);
  }

  async function loadSample(name) {
    setStatus(`Loading sample: ${name}…`);
    const res = await fetch(`/api/sample?name=${encodeURIComponent(name)}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(typeof err.detail === "string" ? err.detail : "Failed to load sample");
    }
    const data = await res.json();
    clearFileSelection();
    logText.value = data.content;
    setStatus(`Sample "${name}" loaded. Ready to analyze.`);
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  /** Open the browser's print dialog for the report; "Save as PDF" is one of its printers. */
  function printReport(result) {
    document.getElementById("printFrame")?.remove();
    const frame = document.createElement("iframe");
    frame.id = "printFrame";
    frame.className = "print-frame";
    frame.title = "Printable report";
    frame.addEventListener("load", () => {
      frame.contentWindow.focus();
      frame.contentWindow.print();
    });
    frame.srcdoc = LogTraceReport.toHtml(result);
    document.body.appendChild(frame);
  }

  function renderResults(data) {
    lastResult = data;
    results.classList.remove("hidden");

    $("statLines").textContent = String(data.lines_analyzed ?? 0);
    $("statEvents").textContent = String(data.suspicious_events ?? (data.timeline || []).length);

    const risk = safeToken(data.overall_risk, ALLOWED_RISK, "Low");
    const riskEl = $("statRisk");
    riskEl.textContent = risk;
    riskEl.className = `value risk-${risk}`;

    $("summaryText").textContent = data.summary || "";
    $("providerUsed").textContent = LogTraceReport.analyzer(data.provider_used) || "—";

    const flags = Array.isArray(data.flags) ? data.flags : [];
    $("flags").classList.toggle("hidden", !flags.length);
    $("flagList").replaceChildren(
      ...flags.map((flag) => {
        const item = document.createElement("li");
        const value = document.createElement("code");
        value.textContent = flag.value;
        const where = document.createElement("span");
        where.className = "hint";
        where.textContent = `line ${flag.line} · ${flag.encoding}`;
        item.append(value, where);
        return item;
      })
    );

    const steps = Array.isArray(data.recommendations) ? data.recommendations : [];
    $("nextSteps").classList.toggle("hidden", !steps.length);
    $("nextStepsList").replaceChildren(
      ...steps.map((step) => {
        const item = document.createElement("li");
        item.textContent = step;
        return item;
      })
    );

    const events = Array.isArray(data.timeline) ? data.timeline : [];
    const ips = [...new Set(events.map((e) => e.source_ip || "N/A"))];
    $("filterIp").replaceChildren(
      new Option("All", ""),
      ...ips.map((ip) => new Option(ip, ip))
    );
    $("filterSeverity").value = "";
    $("filterText").value = "";
    $("filters").classList.toggle("hidden", !events.length);

    searchNumber += 1;
    clearSearch();
    renderStats(data.stats);
    renderTimeline();
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  /** Tables of the most common values. Clicking a value searches the log for it. */
  function renderStats(stats) {
    const fields = stats?.fields || [];
    $("statsSection").classList.toggle("hidden", !fields.length);
    $("statsRange").textContent = stats?.first_time
      ? `From ${stats.first_time} to ${stats.last_time}. Select a value to search for it.`
      : "Select a value to search for it.";
    $("fieldStats").replaceChildren(
      ...fields.map((field) => {
        const box = document.createElement("div");
        const title = document.createElement("h3");
        title.textContent = `${field.name} (${field.unique.toLocaleString("en")})`;
        const list = document.createElement("ol");
        for (const { value, count } of field.top) {
          const item = document.createElement("li");
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = value;
          button.title = value;
          button.addEventListener("click", () => {
            const phrase = value.replace(/"/g, " ").trim();
            $("searchText").value = field.name === "Windows event IDs" ? `EventID": ${value},` : `"${phrase}"`;
            runSearch(0);
            $("searchForm").scrollIntoView({ behavior: "smooth", block: "start" });
          });
          const number = document.createElement("span");
          number.textContent = count.toLocaleString("en");
          item.append(button, number);
          list.append(item);
        }
        box.append(title, list);
        return box;
      })
    );
  }

  function clearSearch() {
    $("searchText").value = "";
    $("searchStatus").textContent = "";
    $("matches").replaceChildren();
    $("matches").classList.add("hidden");
    $("moreBtn").classList.add("hidden");
  }

  let searchNumber = 0;
  let shownMatches = 0;

  async function runSearch(offset) {
    const query = $("searchText").value.trim();
    if (!query || !lastResult?.log_id) return;
    const current = ++searchNumber; // ignore answers to older searches
    const status = $("searchStatus");
    try {
      const res = await fetch("/api/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ log_id: lastResult.log_id, query, offset }),
      });
      const data = await res.json();
      if (current !== searchNumber) return;
      if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Search failed");
      const rows = data.matches.map((match) => {
        const row = document.createElement("div");
        const number = document.createElement("span");
        number.textContent = match.line;
        const text = document.createElement("code");
        text.textContent = match.text;
        row.append(number, text);
        return row;
      });
      if (offset) $("matches").append(...rows);
      else $("matches").replaceChildren(...rows);
      shownMatches = offset + rows.length;
      $("matches").classList.toggle("hidden", !shownMatches);
      $("moreBtn").classList.toggle("hidden", shownMatches >= data.total);
      status.classList.remove("error");
      status.textContent = `${plural(data.total, "matching line")}, showing ${shownMatches.toLocaleString("en")}.`;
    } catch (err) {
      if (current !== searchNumber) return;
      status.classList.add("error");
      status.textContent = err.message || String(err);
    }
  }

  function matchesFilters(event) {
    const severity = $("filterSeverity").value;
    const ip = $("filterIp").value;
    const query = $("filterText").value.trim().toLowerCase();
    if (severity && event.severity !== severity) return false;
    if (ip && (event.source_ip || "N/A") !== ip) return false;
    const text = [event.event_title, event.description, ...(event.evidence || []), ...(event.decoded || []).map((d) => d.text)].join("\n");
    return text.toLowerCase().includes(query);
  }

  function renderTimeline() {
    const all = Array.isArray(lastResult?.timeline) ? lastResult.timeline : [];
    const events = all.filter(matchesFilters);
    $("filterCount").textContent = `Showing ${events.length} of ${all.length}`;

    timeline.replaceChildren();
    if (!events.length) {
      const empty = document.createElement("p");
      empty.className = "hint";
      empty.textContent = all.length
        ? "No events match these filters."
        : "No suspicious events were identified in this log set.";
      timeline.appendChild(empty);
      return;
    }

    events.forEach((event, index) => {
      const severity = safeToken(event.severity, ALLOWED_SEVERITY, "Info");

      const article = document.createElement("article");
      article.className = `event sev-${severity}`;
      article.style.animationDelay = `${Math.min(index * 0.04, 0.4)}s`;

      const top = document.createElement("div");
      top.className = "event-top";

      const badge = document.createElement("span");
      badge.className = `badge ${severity}`;
      badge.textContent = severity;

      const title = document.createElement("h3");
      title.className = "event-title";
      title.textContent = event.event_title || "Event";

      top.append(badge, title);

      const meta = document.createElement("div");
      meta.className = "event-meta";
      meta.textContent = `${event.timestamp || "N/A"} · ${event.source_ip || "N/A"}`;

      const desc = document.createElement("p");
      desc.className = "event-desc";
      desc.textContent = event.description || "";

      article.append(top, meta, desc);

      if (event.evidence?.length) {
        const evidence = document.createElement("pre");
        evidence.className = "evidence";
        evidence.textContent = event.evidence.join("\n");
        article.append(evidence);
      }

      if (event.decoded?.length) {
        const decoded = document.createElement("dl");
        decoded.className = "decoded";
        for (const item of event.decoded) {
          const label = document.createElement("dt");
          label.textContent = `Decoded from ${item.encoding}`;
          const text = document.createElement("dd");
          text.textContent = item.text;
          decoded.append(label, text);
        }
        article.append(decoded);
      }
      timeline.appendChild(article);
    });
  }

  async function analyze() {
    const text = logText.value.trim();
    const flagPrefix = $("flagPrefix").value.trim().replace(/\{.*$/, "");
    if (!/^[\w-]*$/.test(flagPrefix)) {
      setStatus("The flag prefix can only contain letters, digits, _ and -.", true);
      return;
    }
    analyzeBtn.disabled = true;
    setStatus("Analyzing logs…");

    try {
      let res;
      if (selectedFile) {
        const form = new FormData();
        form.append("file", selectedFile);
        form.append("flag_prefix", flagPrefix);
        res = await fetch("/api/analyze/file", { method: "POST", body: form });
      } else if (text) {
        res = await fetch("/api/analyze/text", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, flag_prefix: flagPrefix }),
        });
      } else {
        throw new Error("Provide a log file or paste log text first.");
      }

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        const detail = err.detail;
        const message =
          typeof detail === "string"
            ? detail
            : Array.isArray(detail)
              ? detail.map((d) => d.msg).join("; ")
              : "Analysis failed";
        throw new Error(message);
      }

      const data = await res.json();
      renderResults(data);
      setStatus(
        `Done: ${plural(data.suspicious_events, "event")}, ${plural(data.flags?.length || 0, "flag")}, ${data.overall_risk.toLowerCase()} risk.`
      );
    } catch (err) {
      setStatus(err.message || String(err), true);
    } finally {
      analyzeBtn.disabled = false;
    }
  }

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    selectFile(file);
  });

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    selectFile(file);
  });

  logText.addEventListener("input", () => {
    if (selectedFile && logText.value) {
      clearFileSelection();
      setStatus("Using pasted text instead of the selected file.");
    }
  });

  ["filterSeverity", "filterIp", "filterText"].forEach((id) =>
    $(id).addEventListener("input", renderTimeline)
  );

  $("searchForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runSearch(0);
  });
  $("moreBtn").addEventListener("click", () => runSearch(shownMatches));

  $("analyzeBtn").addEventListener("click", analyze);
  $("loadSampleBtn").addEventListener("click", () =>
    loadSample("apache").catch((err) => setStatus(err.message, true))
  );
  $("sampleApacheBtn").addEventListener("click", () =>
    loadSample("apache").catch((err) => setStatus(err.message, true))
  );
  $("sampleSshBtn").addEventListener("click", () =>
    loadSample("ssh").catch((err) => setStatus(err.message, true))
  );

  $("sampleJsonBtn").addEventListener("click", () =>
    loadSample("json").catch((err) => setStatus(err.message, true))
  );

  $("sampleWindowsBtn").addEventListener("click", () =>
    loadSample("windows").catch((err) => setStatus(err.message, true))
  );

  $("sampleCtfBtn").addEventListener("click", () =>
    loadSample("ctf").catch((err) => setStatus(err.message, true))
  );

  $("clearBtn").addEventListener("click", () => {
    clearFileSelection();
    logText.value = "";
    results.classList.add("hidden");
    lastResult = null;
    setStatus("");
  });

  $("exportHtmlBtn").addEventListener("click", () => {
    if (lastResult) downloadBlob("incident-report.html", LogTraceReport.toHtml(lastResult), "text/html");
  });

  $("printBtn").addEventListener("click", () => {
    if (lastResult) printReport(lastResult);
  });

  $("exportJsonBtn").addEventListener("click", () => {
    if (!lastResult) return;
    downloadBlob(
      "incident-timeline.json",
      JSON.stringify({ ...lastResult, log_id: undefined }, null, 2),
      "application/json"
    );
  });

  $("exportMdBtn").addEventListener("click", () => {
    if (!lastResult) return;
    downloadBlob("incident-timeline.md", LogTraceReport.toMarkdown(lastResult), "text/markdown");
  });
})();
