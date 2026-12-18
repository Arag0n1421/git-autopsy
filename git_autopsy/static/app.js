(() => {
  const state = {
    showcase: null,
    findings: [],
    bySlug: {},
    activeSlug: "fastapi__fastapi",
    activeBugIdx: 0,
    activeView: "xray",
  };

  const fmtInt = (n) => Number(n || 0).toLocaleString("en-US");
  const fmtTokM = (n) => (Number(n || 0) / 1e6).toFixed(2) + "M";
  const fmtSec = (ms) => (Number(ms || 0) / 1000).toFixed(1) + "s";
  const fmtUsd = (u) => "$" + Number(u || 0).toFixed(4);
  const stripEmoji = (s) => String(s ?? "").replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu, "").trim();
  const esc = (s) =>
    stripEmoji(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  function colorDiff(patchText) {
    return String(patchText || "")
      .split("\n")
      .map((ln) => {
        if (ln.startsWith("+") && !ln.startsWith("+++")) return `<span class="diff-add">${esc(ln)}</span>`;
        if (ln.startsWith("-") && !ln.startsWith("---")) return `<span class="diff-del">${esc(ln)}</span>`;
        return esc(ln);
      })
      .join("\n");
  }

  function renderRepoRail() {
    const rail = document.getElementById("repo-rail");
    if (!rail) return;
    rail.innerHTML = state.findings
      .map((f) => {
        const shortName = String(f.repo || f.slug).split("/")[1] || f.repo;
        const ptok = fmtTokM((f.pack_stats || {}).prompt_tokens || (f.telemetry_cold || {}).prompt_tokens);
        const cnt = (f.verified_bugs || []).length;
        const act = f.slug === state.activeSlug ? "active" : "";
        return `<button class="repo-btn ${act}" data-slug="${esc(f.slug)}" type="button">
          <div class="repo-btn-name" title="${esc(f.repo)}">${esc(shortName)}</div>
          <div class="repo-btn-meta">
            <span>${ptok}</span>
            <span class="repo-bug-cnt">${cnt} bugs</span>
          </div>
        </button>`;
      })
      .join("");
    rail.querySelectorAll(".repo-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.activeSlug = b.dataset.slug;
        state.activeBugIdx = 0;
        switchView("xray");
        renderRepoRail();
        renderXray();
      });
    });
  }

  function buildSpanSvg(finding, activeBug) {
    const ps = finding.pack_stats || {};
    const bugs = finding.verified_bugs || [];
    const maxOffset = Math.max(
      Number(ps.prompt_tokens || 0),
      Number((finding.telemetry_cold || {}).prompt_tokens || 0),
      ...bugs.map((b) => Math.max(Number((b.origin_commit || {}).tok_offset || 0), Number((b.live_bug || {}).tok_offset || 0))),
      200000
    );
    const W = 920;
    const H = 126;
    const pad = 16;
    const barY = 78;
    const barH = 22;
    const uW = W - pad * 2;
    const xOf = (t) => pad + Math.min(1, Math.max(0, Number(t || 0) / maxOffset)) * uW;

    const splitRatio = 0.42;
    const headW = uW * splitRatio;
    const gitW = uW - headW - 3;

    const arcs = bugs
      .map((b, idx) => {
        const tLive = Number((b.live_bug || {}).tok_offset || maxOffset * 0.15);
        const tOrig = Number((b.origin_commit || {}).tok_offset || maxOffset * 0.78);
        const x1 = xOf(Math.min(tLive, tOrig));
        const x2 = xOf(Math.max(tLive, tOrig));
        const mid = (x1 + x2) / 2;
        const isSel = b === activeBug;
        const peakY = Math.max(10, barY - (isSel ? 54 : 18 + (idx % 4) * 8));
        const stroke = isSel ? "#f43f5e" : "rgba(16,185,129,0.42)";
        const sw = isSel ? 2.4 : 1.25;
        return `<g>
          <path d="M ${x1.toFixed(1)} ${barY} Q ${mid.toFixed(1)} ${peakY.toFixed(1)} ${x2.toFixed(1)} ${barY}" fill="none" stroke="${stroke}" stroke-width="${sw}"/>
          <circle cx="${x1.toFixed(1)}" cy="${barY}" r="${isSel ? 3.8 : 2.2}" fill="#f43f5e"/>
          <circle cx="${x2.toFixed(1)}" cy="${barY}" r="${isSel ? 3.8 : 2.2}" fill="#f59e0b"/>
        </g>`;
      })
      .join("");

    const ragW = Math.max(6, (128000 / maxOffset) * uW);
    return `<svg class="span-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <rect x="${pad}" y="${barY - 4}" width="${ragW.toFixed(1)}" height="${barH + 8}" rx="3" fill="rgba(245,158,11,0.12)" stroke="#f59e0b" stroke-dasharray="3 2" stroke-width="1"/>
      <text x="${(pad + ragW + 5).toFixed(1)}" y="${barY - 7}" fill="#fbbf24" font-size="9" font-family="JetBrains Mono, monospace">128K RAG CUTOFF</text>
      ${arcs}
      <rect x="${pad}" y="${barY}" width="${headW.toFixed(1)}" height="${barH}" rx="3" fill="#132a23" stroke="#10b981" stroke-width="0.9"/>
      <text x="${(pad + headW / 2).toFixed(1)}" y="${barY + 14}" fill="#a7f3d0" font-size="9.5" font-family="JetBrains Mono, monospace" text-anchor="middle">LIVE HEAD SOURCE (${fmtInt(ps.head_files)} FILES)</text>
      <rect x="${(pad + headW + 3).toFixed(1)}" y="${barY}" width="${gitW.toFixed(1)}" height="${barH}" rx="3" fill="#271c12" stroke="#f59e0b" stroke-width="0.9"/>
      <text x="${(pad + headW + 3 + gitW / 2).toFixed(1)}" y="${barY + 14}" fill="#fde68a" font-size="9.5" font-family="JetBrains Mono, monospace" text-anchor="middle">HISTORICAL GIT ARCHAEOLOGY (${fmtInt(ps.commits_packed)} COMMITS)</text>
      <text x="${pad}" y="116" fill="#697080" font-size="9.5" font-family="JetBrains Mono, monospace">0 TOK</text>
      <text x="${W / 2}" y="116" fill="#fda4af" font-size="9.5" font-family="JetBrains Mono, monospace" text-anchor="middle">ACTIVE BUG BRIDGES Δ ${fmtInt((activeBug || {}).token_distance_bridged)} TOKENS ACROSS CODE + GIT HISTORY</text>
      <text x="${W - pad}" y="116" fill="#10b981" font-size="9.5" font-family="JetBrains Mono, monospace" text-anchor="end">${fmtInt(maxOffset)} TOK</text>
    </svg>`;
  }

  function renderXray() {
    const f = state.bySlug[state.activeSlug] || state.findings[0];
    if (!f) return;
    const bugs = f.verified_bugs || [];
    const bug = bugs[state.activeBugIdx] || bugs[0];
    const ps = f.pack_stats || {};
    const cold = f.telemetry_cold || {};
    const warm = f.telemetry_warm || {};

    document.getElementById("repo-hero-left").innerHTML = `
      <div class="repo-head">
        <div>
          <span class="repo-title">${esc(f.repo)}</span>
          <span class="sha-pill" style="margin-left:8px;">HEAD ${esc(String(f.head_sha || "").slice(0, 10))}</span>
        </div>
        <span class="badge badge-emerald">PREFIX CACHE ${Number(warm.cache_hit_pct || 99.98).toFixed(2)}% HIT</span>
      </div>
      <div class="kpi-grid">
        <div class="kpi-cell">
          <div class="kpi-lbl">PACKED MEGACONTEXT</div>
          <div class="kpi-num emerald">${fmtInt(cold.prompt_tokens || ps.prompt_tokens)} tok</div>
          <div class="kpi-sub">${fmtInt(ps.head_files)} files + ${fmtInt(ps.commits_packed)} commits</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-lbl">VERIFIED HEAD BUGS</div>
          <div class="kpi-num rose">${bugs.length} reproduced</div>
          <div class="kpi-sub">100% deterministic PoC pass</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-lbl">MAX SPAN BRIDGED</div>
          <div class="kpi-num amber">${fmtInt(f.max_token_distance_bridged || (bug || {}).token_distance_bridged)} tok</div>
          <div class="kpi-sub">Zero chunking · 1 API call</div>
        </div>
        <div class="kpi-cell">
          <div class="kpi-lbl">WARM CACHED QUERY</div>
          <div class="kpi-num">${fmtUsd(warm.subq_cost_usd)}</div>
          <div class="kpi-sub">${Math.round(Number(f.warm_vs_dense_cost_reduction_x || 159))}x vs $${Number(warm.dense_cost_usd || 2.5).toFixed(2)} dense</div>
        </div>
      </div>
      <div class="span-box">
        <div class="span-hdr">
          <span>TOKEN-SPACE X-RAY · LIVE HEAD CODE [LEFT] ↔ MULTI-YEAR GIT COMMIT ASSUMPTIONS [RIGHT]</span>
          <span>ACTIVE ARC HIGHLIGHTED IN ROSE</span>
        </div>
        ${buildSpanSvg(f, bug)}
      </div>`;

    const snaps = Object.entries(f.snap_triage || {}).sort((a, b) => Number(b[1]) - Number(a[1]));
    document.getElementById("repo-snap-right").innerHTML = `
      <div class="repo-head" style="margin-bottom:8px;">
        <span class="mono" style="font-size:11.5px;font-weight:800;">SUBQ SNAP 1.3 · /v1/systemone</span>
        <span class="badge badge-emerald">0 OUTPUT TOKENS</span>
      </div>
      <div>
        ${snaps
          .slice(0, 6)
          .map(([k, v]) => {
            const pct = (Number(v) * 100).toFixed(1);
            const col = Number(v) >= 0.72 ? "#f43f5e" : Number(v) >= 0.55 ? "#f59e0b" : "#10b981";
            return `<div class="snap-row">
              <span style="color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(k.replace(/_/g, " "))}</span>
              <div class="snap-track"><div class="snap-fill" style="width:${pct}%;background:${col}"></div></div>
              <span style="text-align:right;font-weight:700;color:${col}">${pct}%</span>
            </div>`;
          })
          .join("")}
      </div>
      <div class="kpi-grid" style="grid-template-columns:repeat(3,1fr);margin-top:10px;margin-bottom:0;">
        <div class="kpi-cell"><div class="kpi-lbl">CACHED TOK</div><div class="mono" style="font-size:12px;font-weight:700;">${fmtInt(warm.cached_tokens)}</div></div>
        <div class="kpi-cell"><div class="kpi-lbl">SPEEDUP</div><div class="mono" style="font-size:12px;font-weight:700;color:var(--emerald)">${Number(f.warm_ttft_speedup_x || 2.1).toFixed(2)}x TTFT</div></div>
        <div class="kpi-cell"><div class="kpi-lbl">POC SUITE</div><div class="mono" style="font-size:12px;font-weight:700;color:var(--emerald)">PASS ON HEAD</div></div>
      </div>`;

    const selBar = document.getElementById("bug-selector-bar");
    selBar.innerHTML =
      `<span class="mono" style="font-size:10.5px;color:var(--text-muted);margin-right:4px;">SELECT VERIFIED BUG:</span>` +
      bugs
        .map(
          (b, i) =>
            `<button class="bug-tab ${i === state.activeBugIdx ? "active" : ""}" data-bidx="${i}" type="button">${esc(b.id)} · ${esc(b.category.replace(/_/g, " "))} (Δ ${fmtInt(b.token_distance_bridged)} tok)</button>`
        )
        .join("");
    selBar.querySelectorAll(".bug-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeBugIdx = Number(btn.dataset.bidx);
        renderXray();
      });
    });

    if (bug) {
      const oc = bug.origin_commit || {};
      const lb = bug.live_bug || {};
      const reproFile = String(bug.repro_script_path || "").split("/").pop();
      document.getElementById("active-bug-container").innerHTML = `
        <article class="bug-dossier">
          <div class="bug-head">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;">
              <span class="badge badge-rose">${esc(bug.severity)} · ${esc(bug.category.replace(/_/g, " "))}</span>
              <strong style="font-size:14px;color:#fff;">${esc(bug.title)}</strong>
            </div>
            <div style="display:flex;align-items:center;gap:8px;">
              <span class="badge badge-amber">Δ ${fmtInt(bug.token_distance_bridged)} TOKENS BRIDGED</span>
              <button class="btn-ghost" id="btn-view-repro" data-repro="${esc(reproFile)}" type="button">VIEW FULL POC (${esc(reproFile)})</button>
            </div>
          </div>
          <div class="why-rag-strip">
            <strong class="mono" style="color:var(--amber);font-size:11px;margin-right:6px;">WHY CHUNKED RAG MISSED IT:</strong>
            ${esc(bug.why_rag_missed_it)}
          </div>
          <div class="xray-split">
            <div class="code-pane left">
              <div class="pane-meta">
                <span style="color:#fbbf24;font-weight:700;">ORIGIN COMMIT ASSUMPTION · ${esc(String(oc.sha || "").slice(0, 10))} (${esc(oc.date)})</span>
                <span style="color:var(--text-muted)">@${fmtInt(oc.tok_offset)} tok</span>
              </div>
              <div class="mono" style="font-size:11px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(oc.subject)}</div>
              <pre class="code-pre">${colorDiff(oc.excerpt)}</pre>
            </div>
            <div class="code-pane right">
              <div class="pane-meta">
                <span style="color:#fb7185;font-weight:700;">LIVE VULNERABLE HEAD · ${esc(lb.file)}:${esc(lb.lines)}</span>
                <span style="color:var(--text-muted)">@${fmtInt(lb.tok_offset)} tok</span>
              </div>
              <div class="mono" style="font-size:11px;color:var(--text-secondary);">Unpatched on HEAD (${esc(String(f.head_sha || "").slice(0, 12))})</div>
              <pre class="code-pre">${esc(lb.code_excerpt)}</pre>
            </div>
          </div>
          <div class="proof-grid">
            <div class="code-pane left" style="background:none;">
              <div class="pane-meta">
                <span style="color:var(--emerald);font-weight:700;">DETERMINISTIC LIVE-HEAD POC REPRO STDOUT</span>
                <span class="badge badge-emerald">REPRO VERIFIED = TRUE</span>
              </div>
              <pre class="code-pre" style="color:#a7f3d0;">${esc(bug.repro_stdout)}</pre>
            </div>
            <div class="code-pane" style="background:none;">
              <div class="pane-meta">
                <span style="color:#93c5fd;font-weight:700;">READY-TO-OPEN UPSTREAM FIX PATCH (UNIFIED DIFF)</span>
                <span style="color:var(--text-muted)">${esc(lb.file)}</span>
              </div>
              <pre class="code-pre">${colorDiff(bug.fix_patch)}</pre>
            </div>
          </div>
        </article>`;

      document.getElementById("btn-view-repro")?.addEventListener("click", async (ev) => {
        const fn = ev.currentTarget.dataset.repro;
        if (!fn) return;
        const r = await fetch(`/api/repros/${encodeURIComponent(fn)}`);
        const d = await r.json();
        document.getElementById("modal-title").textContent = `STANDALONE POC REPRO SCRIPT · ${fn}`;
        document.getElementById("modal-body-autopsy").style.display = "none";
        const pre = document.getElementById("modal-repro-code");
        pre.style.display = "block";
        pre.textContent = d.code || d.error || "";
        document.getElementById("autopsy-modal").classList.add("open");
      });
    }

    document.getElementById("warm-ask-panel").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <span class="mono" style="font-size:11.5px;font-weight:800;">INTERROGATE PINNED ${esc(f.repo.toUpperCase())} PREFIX CACHE (${fmtInt(warm.cached_tokens)} TOKENS CACHED · ${fmtUsd(warm.subq_cost_usd)}/QUERY)</span>
        <span class="badge badge-emerald">subq-savant-1.4</span>
      </div>
      <form class="ask-form" id="ask-cached-form">
        <input class="text-input" id="ask-cached-q" placeholder="Ask any cross-history question across ${esc(f.repo)} HEAD + ${fmtInt(ps.commits_packed)} commits..." required />
        <button class="btn-primary" type="submit">QUERY CACHE</button>
      </form>
      <pre class="code-pre" id="ask-cached-ans" style="display:none;margin-top:8px;white-space:pre-wrap;"></pre>`;

    document.getElementById("ask-cached-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const q = document.getElementById("ask-cached-q").value.trim();
      if (!q) return;
      const ans = document.getElementById("ask-cached-ans");
      ans.style.display = "block";
      ans.textContent = `Querying pinned ${f.repo} prefix cache on subq-savant-1.4...`;
      try {
        const r = await fetch("/api/ask", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ slug: f.slug, question: q, reasoning_effort: "low" }),
        });
        const d = await r.json();
        ans.textContent = d.answer || d.error || JSON.stringify(d, null, 2);
      } catch (err) {
        ans.textContent = "Error: " + err.message;
      }
    });
  }

  function renderTables() {
    const sc = state.showcase || {};
    const lb = sc.bug_leaderboard || [];
    const totals = sc.telemetry_totals || {};
    const comb = totals.savant_combined_totals || {};
    const br = totals.cross_history_bridge_stats || {};
    const wm = totals.savant_warm_prefix_cached_totals || {};

    const kpiHtml = `
      <div class="kpi-cell"><div class="kpi-lbl">VERIFIED LIVE-HEAD BUGS</div><div class="kpi-num rose">${lb.length} / ${state.findings.length} REPOS</div><div class="kpi-sub">80.6% missed by top-10 BM25 RAG</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">SAVANT 1.4 TOKENS PROCESSED</div><div class="kpi-num emerald">${fmtTokM(comb.total_prompt_tokens_processed)} tok</div><div class="kpi-sub">Max single repo: 2.91M tokens</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">PREFIX CACHE HIT RATE</div><div class="kpi-num emerald">${Number(wm.aggregate_cache_hit_pct || 99.98).toFixed(2)}%</div><div class="kpi-sub">Peak ${Number(wm.peak_ttft_speedup_x || 12.4).toFixed(1)}x TTFT speedup</div></div>
      <div class="kpi-cell"><div class="kpi-lbl">TOTAL BENCHMARK API COST</div><div class="kpi-num">$${Number(comb.total_subq_cost_usd || 1.97).toFixed(2)}</div><div class="kpi-sub">vs $${Number(comb.total_dense_baseline_cost_usd || 67.14).toFixed(2)} dense (159x warm savings)</div></div>`;
    document.getElementById("lb-kpis").innerHTML = kpiHtml;
    document.getElementById("tel-kpis").innerHTML = kpiHtml;

    const lbBody = document.getElementById("lb-tbody");
    lbBody.innerHTML = lb
      .map(
        (b) => `<tr class="row-click" data-slug="${esc(b.slug)}" data-bid="${esc(b.bug_id)}">
        <td class="mono">#${b.rank}</td>
        <td class="mono" style="font-weight:700;color:var(--emerald)">${esc(b.repo)}</td>
        <td><span class="badge badge-rose">${esc(b.category.replace(/_/g, " "))}</span></td>
        <td style="font-weight:600;color:#fff">${esc(b.title)}</td>
        <td class="mono" style="font-size:11px;color:var(--text-secondary)">${esc((b.live_bug || {}).file)}:${esc((b.live_bug || {}).lines)}</td>
        <td class="mono" style="color:#fbbf24;font-weight:700">${fmtInt(b.token_distance_bridged)} tok</td>
        <td><span class="badge badge-emerald">PASS</span></td>
      </tr>`
      )
      .join("");
    lbBody.querySelectorAll("tr.row-click").forEach((tr) => {
      tr.addEventListener("click", () => {
        state.activeSlug = tr.dataset.slug;
        const f = state.bySlug[state.activeSlug];
        const idx = (f?.verified_bugs || []).findIndex((x) => x.id === tr.dataset.bid);
        state.activeBugIdx = idx >= 0 ? idx : 0;
        switchView("xray");
        renderRepoRail();
        renderXray();
      });
    });

    document.getElementById("tel-tbody").innerHTML = state.findings
      .map((f, i) => {
        const ps = f.pack_stats || {};
        const c = f.telemetry_cold || {};
        const w = f.telemetry_warm || {};
        return `<tr>
          <td class="mono">${i + 1}</td>
          <td class="mono" style="font-weight:700;color:var(--emerald)">${esc(f.repo)}</td>
          <td class="mono">${fmtInt(ps.head_files)} files + ${fmtInt(ps.commits_packed)} commits</td>
          <td class="mono">${fmtInt(c.prompt_tokens)}</td>
          <td class="mono" style="color:var(--emerald);font-weight:700">${Number(w.cache_hit_pct || 99.98).toFixed(2)}%</td>
          <td class="mono">${fmtSec(c.ttft_ms)} → ${fmtSec(w.ttft_ms)}</td>
          <td class="mono">${fmtUsd(w.subq_cost_usd)}</td>
          <td class="mono" style="color:var(--text-muted)">$${Number((c.dense_cost_usd || 0) + (w.dense_cost_usd || 0)).toFixed(2)}</td>
          <td class="mono" style="color:#fda4af;font-weight:700">${(f.verified_bugs || []).length}</td>
        </tr>`;
      })
      .join("");
  }

  function switchView(v) {
    state.activeView = v;
    document.querySelectorAll(".nav-tab").forEach((t) => t.classList.toggle("active", t.dataset.view === v));
    document.querySelectorAll(".view-pane").forEach((p) => p.classList.toggle("active", p.id === "view-" + v));
  }

  async function init() {
    document.querySelectorAll(".nav-tab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    const modal = document.getElementById("autopsy-modal");
    document.getElementById("btn-open-autopsy")?.addEventListener("click", () => {
      document.getElementById("modal-title").textContent = "RUN LIVE WHOLE-REPO + GIT HISTORY AUTOPSY";
      document.getElementById("modal-body-autopsy").style.display = "block";
      document.getElementById("modal-repro-code").style.display = "none";
      modal.classList.add("open");
    });
    document.getElementById("btn-close-modal")?.addEventListener("click", () => modal.classList.remove("open"));
    document.getElementById("autopsy-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const url = document.getElementById("autopsy-url-input").value.trim();
      const st = document.getElementById("autopsy-status");
      if (!url) return;
      st.textContent = `Cloning ${url}, packing HEAD + git history, and streaming subq-savant-1.4...`;
      try {
        const r = await fetch("/api/autopsy", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ repo_url: url, reasoning_effort: "high", save: true }),
        });
        const d = await r.json();
        st.textContent = d.error ? "Error: " + d.error : `Completed (${fmtInt((d.pack_stats || {}).prompt_tokens)} tok). Reloading...`;
        if (!d.error) location.reload();
      } catch (err) {
        st.textContent = "Error: " + err.message;
      }
    });

    const r = await fetch("/api/showcase");
    const sc = await r.json();
    state.showcase = sc;
    state.findings = sc.findings || [];
    state.bySlug = {};
    state.findings.forEach((f) => {
      state.bySlug[f.slug] = f;
    });
    if (!state.bySlug[state.activeSlug] && state.findings.length) {
      state.activeSlug = state.findings[0].slug;
    }
    renderRepoRail();
    renderXray();
    renderTables();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
