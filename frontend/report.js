/* Builds the Markdown and HTML reports. Pure functions: no access to the page or network. */
const LogTraceReport = (() => {
  const RANK = { Info: 0, Warning: 1, Critical: 2 };

  /** One row per source address, most severe first. */
  function sources(result) {
    const rows = new Map();
    for (const event of result.timeline || []) {
      const ip = event.source_ip;
      if (!ip || ip === "N/A") continue;
      const row = rows.get(ip) || { ip, events: 0, severity: "Info", first: event.timestamp, titles: new Set() };
      row.events += 1;
      row.titles.add(event.event_title);
      if ((RANK[event.severity] ?? 0) > RANK[row.severity]) row.severity = event.severity;
      rows.set(ip, row);
    }
    return [...rows.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || b.events - a.events);
  }

  /** Plain name for the "provider_used" value from the API. */
  function analyzer(provider) {
    const fallback = /^heuristic\(fallback-from-(\w+)\)$/.exec(provider || "");
    if (fallback) return `built-in rules (${fallback[1]} was unavailable)`;
    return { heuristic: "built-in rules", gemini: "Gemini", openai: "OpenAI" }[provider] || provider;
  }

  // Log content is attacker-controlled: stop it from becoming markup in the report.
  function md(value) {
    return String(value ?? "")
      .replace(/\s+/g, " ")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/([\\`*_[\]|!#])/g, "\\$1");
  }

  function html(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toMarkdown(result) {
    const lines = [
      "# Incident Timeline Report",
      "",
      `**Overall risk:** ${md(result.overall_risk)}`,
      `**Lines analyzed:** ${md(result.lines_analyzed)}`,
      `**Suspicious events:** ${md(result.suspicious_events)}`,
      `**Analyzed by:** ${md(analyzer(result.provider_used))}`,
      "",
      "## Executive Summary",
      "",
      md(result.summary),
      "",
    ];
    if (result.flags?.length) {
      lines.push("## Flags Found", "");
      for (const f of result.flags) lines.push(`- ${md(f.value)} (line ${md(f.line)}, ${md(f.encoding)})`);
      lines.push("");
    }
    if (result.recommendations?.length) {
      lines.push("## Recommended Next Steps", "");
      result.recommendations.forEach((step, i) => lines.push(`${i + 1}. ${md(step)}`));
      lines.push("");
    }
    const ips = sources(result);
    if (ips.length) {
      lines.push("## Source Addresses", "", "| Address | Severity | Events | Activity |", "| --- | --- | --- | --- |");
      for (const s of ips) lines.push(`| ${md(s.ip)} | ${md(s.severity)} | ${s.events} | ${md([...s.titles].join(", "))} |`);
      lines.push("");
    }
    lines.push("## Timeline", "");
    for (const event of result.timeline || []) {
      lines.push(`### ${md(event.event_title)}`, "");
      lines.push(`- **Timestamp:** ${md(event.timestamp)}`);
      lines.push(`- **Severity:** ${md(event.severity)}`);
      lines.push(`- **Source IP:** ${md(event.source_ip)}`);
      lines.push(`- **Description:** ${md(event.description)}`);
      for (const line of event.evidence || []) lines.push(`- **Evidence:** ${md(line)}`);
      for (const d of event.decoded || []) lines.push(`- **Decoded from ${md(d.encoding)}:** ${md(d.text)}`);
      lines.push("");
    }
    return lines.join("\n");
  }

  const STYLE = `
    :root { --ink: #0b1f33; --soft: #3a5168; --line: #cbd5df; }
    * { box-sizing: border-box; }
    body { margin: 0 auto; padding: 2rem; max-width: 60rem; color: var(--ink); background: #fff;
      font: 15px/1.5 "IBM Plex Sans", system-ui, sans-serif; }
    h1 { margin: 0; font-size: 1.8rem; } h2 { margin: 2rem 0 .6rem; font-size: 1.2rem; }
    h3 { margin: 0; font-size: 1rem; } p { margin: .3rem 0; } .soft { color: var(--soft); }
    header { border-bottom: 3px solid var(--ink); padding-bottom: 1rem; }
    dl { display: flex; flex-wrap: wrap; gap: 1rem 2.5rem; margin: 1rem 0 0; }
    dt { font-size: .8rem; color: var(--soft); } dd { margin: 0; font-size: 1.2rem; font-weight: 600; }
    li { margin: .35rem 0; } table { width: 100%; border-collapse: collapse; }
    th, td { padding: .45rem .6rem .45rem 0; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); }
    th { font-size: .8rem; color: var(--soft); }
    code, pre, .mono { font-family: "IBM Plex Mono", ui-monospace, monospace; font-size: .8rem; }
    pre { margin: .5rem 0 0; padding: .5rem .7rem; background: #f3f6f9; white-space: pre-wrap; overflow-wrap: anywhere; }
    article { padding: .8rem 0; border-bottom: 1px solid var(--line); }
    .Critical { color: #b91c1c; } .High { color: #c2410c; } .Warning, .Medium { color: #b45309; }
    .Info, .Low { color: #0f766e; }
    @media print { body { padding: 0; max-width: none; } h2, h3 { break-after: avoid; }
      article, tr, li { break-inside: avoid; } }
    @page { margin: 18mm; }`;

  // Only known values may become a class name.
  const tone = (value) =>
    ["Info", "Warning", "Critical", "Low", "Medium", "High"].includes(value) ? value : "Info";

  function toHtml(result, createdAt = new Date()) {
    const ips = sources(result);
    const steps = result.recommendations || [];
    const events = result.timeline || [];
    const label = (value) => `<strong class="${tone(value)}">${html(value)}</strong>`;
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LogTrace incident report</title>
<style>${STYLE}</style>
</head>
<body>
<header>
<h1>Incident report</h1>
<p class="soft">Created by LogTrace on ${html(createdAt.toISOString().slice(0, 16).replace("T", " "))} UTC</p>
<dl>
<div><dt>Overall risk</dt><dd class="${tone(result.overall_risk)}">${html(result.overall_risk)}</dd></div>
<div><dt>Suspicious events</dt><dd>${html(result.suspicious_events)}</dd></div>
<div><dt>Lines analyzed</dt><dd>${html(result.lines_analyzed)}</dd></div>
<div><dt>Analyzed by</dt><dd>${html(analyzer(result.provider_used))}</dd></div>
</dl>
</header>
<h2>Summary</h2>
<p>${html(result.summary)}</p>
${result.flags?.length ? `<h2>Flags found</h2>
<table><thead><tr><th>Flag</th><th>Line</th><th>Encoding</th></tr></thead>
<tbody>${result.flags.map((f) => `<tr><td class="mono">${html(f.value)}</td><td>${html(f.line)}</td>` +
      `<td>${html(f.encoding)}</td></tr>`).join("")}</tbody></table>` : ""}
${steps.length ? `<h2>Recommended next steps</h2>
<ol>${steps.map((step) => `<li>${html(step)}</li>`).join("")}</ol>` : ""}
${ips.length ? `<h2>Source addresses</h2>
<table><thead><tr><th>Address</th><th>Severity</th><th>Events</th><th>First seen</th><th>Activity</th></tr></thead>
<tbody>${ips.map((s) => `<tr><td class="mono">${html(s.ip)}</td><td>${label(s.severity)}</td><td>${s.events}</td>` +
      `<td class="mono">${html(s.first)}</td><td>${html([...s.titles].join(", "))}</td></tr>`).join("")}</tbody></table>` : ""}
<h2>Timeline</h2>
${events.map((e) => `<article><h3>${html(e.event_title)}</h3>
<p class="mono">${label(e.severity)} · ${html(e.timestamp)} · ${html(e.source_ip)}</p>
<p>${html(e.description)}</p>${e.evidence?.length ? `<pre>${html(e.evidence.join("\n"))}</pre>` : ""}${(e.decoded || []).map((d) =>
      `<p class="soft">Decoded from ${html(d.encoding)}</p><pre>${html(d.text)}</pre>`).join("")}</article>`).join("\n") ||
      "<p>No suspicious events were identified.</p>"}
<p class="soft">Automated findings can be wrong or incomplete. Check them against the original logs before acting.</p>
</body>
</html>
`;
  }

  return { analyzer, sources, toMarkdown, toHtml };
})();

if (typeof module !== "undefined") module.exports = LogTraceReport;
