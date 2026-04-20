/**
 * app.js — FraudGraph AI Dashboard Logic
 * Handles data fetching, D3.js graph visualization, Chart.js metrics,
 * transaction table, alerts feed, auto-refresh, AND all 8 interactive features:
 *   1. Account Search     5. Click-to-Investigate on Graph
 *   2. CSV Upload         6. Simulate Transaction
 *   3. Report Suspicious  7. Date Range Filter
 *   4. Threshold Slider   8. Email Alert Subscription
 */

// ── State ──────────────────────────────────────────────────────
let currentFilter = "all";
let allTransactions = [];
let graphSimulation = null;
let doughnutCharts = {};
let riskDistChart = null;
let autoRefreshInterval = null;
let currentThreshold = 55;
let searchTimeout = null;

// ── Init ───────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    loadDashboard();
    autoRefreshInterval = setInterval(loadDashboard, 30000);
    initSearch();
    initUploadZone();
});

async function loadDashboard() {
    try {
        await Promise.all([
            loadStats(),
            loadTransactions(),
            loadGraph(),
            loadAlerts(),
            loadMetrics(),
            loadRiskDistribution()
        ]);
        updateStatus("online", "System Active — Monitoring");
    } catch (err) {
        console.error("Dashboard load error:", err);
        updateStatus("error", "Connection Error");
    }
}

function updateStatus(state, text) {
    const dot = document.getElementById("status-indicator");
    const txt = document.getElementById("status-text");
    dot.className = "status-dot" + (state === "scanning" ? " scanning" : "");
    txt.textContent = text;
}

// ── KPI Stats ──────────────────────────────────────────────────
async function loadStats() {
    const res = await fetch("/api/stats");
    const json = await res.json();
    if (!json.success) return;
    const d = json.data;
    animateValue("kpi-total-txns", d.total_transactions);
    animateValue("kpi-fraud-txns", d.fraudulent_transactions);
    animateValue("kpi-flagged", d.flagged_accounts);
    document.getElementById("kpi-fraud-rate").textContent = d.fraud_rate + "%";
}

function animateValue(id, target) {
    const el = document.getElementById(id);
    const current = parseInt(el.textContent.replace(/,/g, "")) || 0;
    if (current === target) return;
    const duration = 800;
    const start = performance.now();
    function update(now) {
        const progress = Math.min((now - start) / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const value = Math.round(current + (target - current) * eased);
        el.textContent = value.toLocaleString();
        if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
}

// ══════════════════════════════════════════════════════════════
// FEATURE 1: Account Search
// ══════════════════════════════════════════════════════════════
function initSearch() {
    const input = document.getElementById("search-input");
    const results = document.getElementById("search-results");

    input.addEventListener("input", () => {
        clearTimeout(searchTimeout);
        const q = input.value.trim();
        if (q.length < 2) { results.classList.remove("active"); return; }
        searchTimeout = setTimeout(() => searchAccounts(q), 300);
    });

    // Close search when clicking outside
    document.addEventListener("click", (e) => {
        if (!e.target.closest("#search-container")) {
            results.classList.remove("active");
        }
    });
}

async function searchAccounts(query) {
    const results = document.getElementById("search-results");
    try {
        const res = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
        const json = await res.json();
        if (!json.success || !json.data.length) {
            results.innerHTML = '<div class="search-result-item"><span class="sr-name">No results found</span></div>';
            results.classList.add("active");
            return;
        }
        results.innerHTML = json.data.map(a => {
            const risk = a.risk_score || 0;
            const riskClass = risk >= 70 ? "risk-high" : risk >= 40 ? "risk-medium" : "risk-low";
            return `<div class="search-result-item" onclick="investigateAccount('${a.account_id}')">
                <div>
                    <div class="sr-name">${a.holder_name}</div>
                    <div class="sr-id">${a.account_id}</div>
                </div>
                <span class="sr-risk ${riskClass}">${risk.toFixed(0)}</span>
            </div>`;
        }).join("");
        results.classList.add("active");
    } catch (err) {
        console.error("Search error:", err);
    }
}

// ══════════════════════════════════════════════════════════════
// FEATURE 5: Click-to-Investigate (Account Detail Modal)
// ══════════════════════════════════════════════════════════════
async function investigateAccount(accountId) {
    const overlay = document.getElementById("modal-overlay");
    const body = document.getElementById("modal-body");
    overlay.classList.add("active");
    body.innerHTML = '<div class="loading-placeholder">Loading account details...</div>';

    // Close search
    document.getElementById("search-results").classList.remove("active");

    try {
        const res = await fetch(`/api/account/${encodeURIComponent(accountId)}`);
        const json = await res.json();
        if (!json.success) {
            body.innerHTML = '<div class="loading-placeholder">Account not found</div>';
            return;
        }
        const { account, transactions, connected_accounts } = json.data;
        const risk = account.risk_score || 0;
        const isRisky = risk >= 50;
        const riskColor = risk >= 70 ? "#f43f5e" : risk >= 40 ? "#f59e0b" : "#10b981";
        const initials = (account.holder_name || "?").split(" ").map(w => w[0]).join("").substring(0, 2);

        body.innerHTML = `
            <div class="modal-account-header">
                <div class="modal-avatar ${isRisky ? 'risky' : 'safe'}">${initials}</div>
                <div>
                    <div class="modal-name">${account.holder_name}</div>
                    <div class="modal-id">${account.account_id} · ${account.account_type} · ${account.country}</div>
                </div>
                <span class="modal-risk-badge" style="background:${riskColor}22;color:${riskColor}">
                    Risk: ${risk.toFixed(0)}
                </span>
            </div>

            <div class="modal-section">
                <h4>Account Statistics</h4>
                <div class="modal-stats">
                    <div class="modal-stat">
                        <div class="modal-stat-value">${account.sent_count || 0}</div>
                        <div class="modal-stat-label">Sent</div>
                    </div>
                    <div class="modal-stat">
                        <div class="modal-stat-value">${account.recv_count || 0}</div>
                        <div class="modal-stat-label">Received</div>
                    </div>
                    <div class="modal-stat">
                        <div class="modal-stat-value" style="color:${riskColor}">${account.fraud_label || 'clean'}</div>
                        <div class="modal-stat-label">Status</div>
                    </div>
                </div>
                <div class="modal-stats" style="margin-top:8px">
                    <div class="modal-stat">
                        <div class="modal-stat-value">$${Number(account.total_sent || 0).toLocaleString()}</div>
                        <div class="modal-stat-label">Total Sent</div>
                    </div>
                    <div class="modal-stat">
                        <div class="modal-stat-value">$${Number(account.total_received || 0).toLocaleString()}</div>
                        <div class="modal-stat-label">Total Received</div>
                    </div>
                    <div class="modal-stat">
                        <div class="modal-stat-value">${connected_accounts.length}</div>
                        <div class="modal-stat-label">Connections</div>
                    </div>
                </div>
            </div>

            <div class="modal-section">
                <h4>Connected Accounts (${connected_accounts.length})</h4>
                <div class="modal-connections">
                    ${connected_accounts.slice(0, 12).map(c => {
                        const cRisk = c.risk_score || 0;
                        const cColor = cRisk >= 70 ? "#f43f5e" : cRisk >= 40 ? "#f59e0b" : "#10b981";
                        return `<div class="modal-conn" onclick="investigateAccount('${c.account_id}')">
                            <div>
                                <div class="modal-conn-name">${c.holder_name}</div>
                                <div class="modal-conn-dir">${c.direction} · ${c.txn_count} txns</div>
                            </div>
                            <span class="sr-risk" style="background:${cColor}22;color:${cColor}">${cRisk.toFixed(0)}</span>
                        </div>`;
                    }).join("")}
                </div>
            </div>

            <div class="modal-section">
                <h4>Recent Transactions (${transactions.length})</h4>
                <div style="max-height:200px;overflow-y:auto">
                    ${transactions.map(t => {
                        const isFraud = t.is_fraudulent === 1;
                        return `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid rgba(255,255,255,0.04);font-size:0.72rem">
                            <span>${t.sender_name} → ${t.receiver_name}</span>
                            <span style="font-weight:600">$${Number(t.amount).toLocaleString()}</span>
                            <span style="color:${isFraud ? '#f43f5e' : '#10b981'}">${isFraud ? '⚠ Fraud' : '✓ Clean'}</span>
                        </div>`;
                    }).join("")}
                </div>
            </div>
        `;
    } catch (err) {
        body.innerHTML = '<div class="loading-placeholder">Error loading account</div>';
        console.error(err);
    }
}

function closeModal() {
    document.getElementById("modal-overlay").classList.remove("active");
}

// Close modal on Escape
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
});

// ══════════════════════════════════════════════════════════════
// FEATURE 2: CSV Upload
// ══════════════════════════════════════════════════════════════
function initUploadZone() {
    const zone = document.getElementById("upload-zone");
    if (!zone) return;

    zone.addEventListener("dragover", (e) => {
        e.preventDefault();
        zone.classList.add("dragover");
    });
    zone.addEventListener("dragleave", () => {
        zone.classList.remove("dragover");
    });
    zone.addEventListener("drop", (e) => {
        e.preventDefault();
        zone.classList.remove("dragover");
        const file = e.dataTransfer.files[0];
        if (file && file.name.endsWith(".csv")) {
            uploadCSV(file);
        } else {
            showUploadStatus("Only CSV files are supported", "error");
        }
    });
    zone.addEventListener("click", () => {
        document.getElementById("file-input").click();
    });
}

function handleFileUpload(input) {
    if (input.files[0]) uploadCSV(input.files[0]);
}

async function uploadCSV(file) {
    const status = document.getElementById("upload-status");
    status.className = "upload-status";
    status.textContent = `Uploading ${file.name}...`;

    const formData = new FormData();
    formData.append("file", file);

    try {
        const res = await fetch("/api/upload", { method: "POST", body: formData });
        const json = await res.json();
        if (json.success) {
            showUploadStatus(`✓ Imported ${json.data.imported} transactions! Re-analyzing...`, "success");
            await loadDashboard();
        } else {
            showUploadStatus(`✗ ${json.error}`, "error");
        }
    } catch (err) {
        showUploadStatus("✗ Upload failed", "error");
    }
}

function showUploadStatus(msg, type) {
    const el = document.getElementById("upload-status");
    el.textContent = msg;
    el.className = `upload-status ${type}`;
}

// ══════════════════════════════════════════════════════════════
// FEATURE 3: Report Suspicious Transaction
// ══════════════════════════════════════════════════════════════
async function reportTransaction(txnId, button) {
    button.disabled = true;
    button.textContent = "Flagging...";

    try {
        const res = await fetch("/api/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ txn_id: txnId })
        });
        const json = await res.json();
        if (json.success) {
            button.textContent = "🚩 Flagged";
            button.classList.add("flagged");
            // Update the transaction in our local state
            const txn = allTransactions.find(t => t.txn_id === txnId);
            if (txn) txn.is_fraudulent = 1;
        }
    } catch (err) {
        button.textContent = "⚠ Flag";
        button.disabled = false;
    }
}

// ══════════════════════════════════════════════════════════════
// FEATURE 4: Risk Threshold Slider
// ══════════════════════════════════════════════════════════════
function updateThreshold(value) {
    currentThreshold = parseInt(value);
    document.getElementById("threshold-value").textContent = value;

    // Re-render graph with new threshold coloring
    // Update alerts visibility based on threshold
    const alerts = document.querySelectorAll(".alert-item");
    alerts.forEach(a => {
        const severity = a.querySelector(".alert-severity");
        if (severity) {
            const isCritical = severity.classList.contains("severity-critical");
            const isHigh = severity.classList.contains("severity-high");
            const isMedium = severity.classList.contains("severity-medium");

            let show = true;
            if (currentThreshold >= 70 && isMedium) show = false;
            if (currentThreshold >= 80 && isHigh) show = false;

            a.style.display = show ? "" : "none";
        }
    });

    // Re-filter transactions based on threshold
    renderTransactions();
}

// ══════════════════════════════════════════════════════════════
// FEATURE 6: Simulate Transaction
// ══════════════════════════════════════════════════════════════
async function simulateTransaction() {
    const sender = document.getElementById("sim-sender").value.trim();
    const receiver = document.getElementById("sim-receiver").value.trim();
    const amount = document.getElementById("sim-amount").value;
    const resultDiv = document.getElementById("sim-result");

    if (!sender || !receiver || !amount) {
        resultDiv.style.display = "block";
        resultDiv.className = "sim-result moderate";
        resultDiv.innerHTML = '<div class="sim-verdict">⚠ Missing Fields</div><p>Please enter sender, receiver, and amount.</p>';
        return;
    }

    try {
        const res = await fetch("/api/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ sender, receiver, amount: parseFloat(amount) })
        });
        const json = await res.json();

        if (!json.success) {
            resultDiv.style.display = "block";
            resultDiv.className = "sim-result moderate";
            resultDiv.innerHTML = `<div class="sim-verdict">⚠ Error</div><p>${json.error}</p>`;
            return;
        }

        const d = json.data;
        const levelClass = d.fraud_probability >= 60 ? "high" : d.fraud_probability >= 30 ? "moderate" : "low";
        const emoji = d.fraud_probability >= 60 ? "🚨" : d.fraud_probability >= 30 ? "⚠️" : "✅";

        resultDiv.style.display = "block";
        resultDiv.className = `sim-result ${levelClass}`;
        resultDiv.innerHTML = `
            <div class="sim-verdict">${emoji} ${d.verdict} — ${d.fraud_probability}% Fraud Probability</div>
            <ul class="sim-factors">
                ${d.risk_factors.map(f => `<li>${f}</li>`).join("")}
            </ul>
        `;
    } catch (err) {
        resultDiv.style.display = "block";
        resultDiv.className = "sim-result moderate";
        resultDiv.innerHTML = '<div class="sim-verdict">✗ Network Error</div>';
    }
}

// ══════════════════════════════════════════════════════════════
// FEATURE 9: Safe Pay Check
// ══════════════════════════════════════════════════════════════
async function checkReceiverSafety() {
    const receiver = document.getElementById("check-receiver").value.trim();
    const resultDiv = document.getElementById("check-result");

    if (!receiver) {
        resultDiv.style.display = "block";
        resultDiv.className = "sim-result moderate";
        resultDiv.innerHTML = '<div class="sim-verdict">⚠ Missing Input</div><p>Please enter a receiver ID or website link.</p>';
        return;
    }

    try {
        const res = await fetch("/api/check-receiver", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ receiver })
        });
        const json = await res.json();

        if (!json.success) {
            resultDiv.style.display = "block";
            resultDiv.className = "sim-result moderate";
            resultDiv.innerHTML = `<div class="sim-verdict">⚠ Error</div><p>${json.error}</p>`;
            return;
        }

        const d = json.data;
        let levelClass = "low";
        let emoji = "✅";
        
        if (d.status === "DANGEROUS") {
            levelClass = "high";
            emoji = "🚨";
        } else if (d.status === "WARNING" || d.status === "UNVERIFIED") {
            levelClass = "moderate";
            emoji = "⚠️";
        }

        resultDiv.style.display = "block";
        resultDiv.className = `sim-result ${levelClass}`;
        resultDiv.innerHTML = `
            <div class="sim-verdict">${emoji} ${d.status}</div>
            <p style="font-size:0.8rem; margin-top:8px">${d.message}</p>
        `;
    } catch (err) {
        resultDiv.style.display = "block";
        resultDiv.className = "sim-result moderate";
        resultDiv.innerHTML = '<div class="sim-verdict">✗ Network Error</div>';
    }
}

// ══════════════════════════════════════════════════════════════
// FEATURE 7: Date Range Filter
// ══════════════════════════════════════════════════════════════
async function applyDateFilter() {
    const start = document.getElementById("date-start").value;
    const end = document.getElementById("date-end").value;

    if (!start && !end) return;

    let url = "/api/transactions?limit=100";
    if (start) url += `&start_date=${start}`;
    if (end) url += `&end_date=${end}T23:59:59`;

    try {
        const res = await fetch(url);
        const json = await res.json();
        if (json.success) {
            allTransactions = json.data;
            renderTransactions();
        }
    } catch (err) {
        console.error("Date filter error:", err);
    }
}

function clearDateFilter() {
    document.getElementById("date-start").value = "";
    document.getElementById("date-end").value = "";
    loadTransactions();
}

// ══════════════════════════════════════════════════════════════
// FEATURE 8: Email Alert Subscription
// ══════════════════════════════════════════════════════════════
async function subscribeAlerts() {
    const email = document.getElementById("sub-email").value.trim();
    const severity = document.getElementById("sub-severity").value;
    const status = document.getElementById("subscribe-status");

    if (!email || !email.includes("@")) {
        status.textContent = "Please enter a valid email";
        status.style.color = "#f43f5e";
        return;
    }

    try {
        const res = await fetch("/api/subscribe", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, min_severity: severity })
        });
        const json = await res.json();
        if (json.success) {
            status.textContent = `✓ ${json.message}`;
            status.style.color = "#10b981";
            document.getElementById("sub-email").value = "";
        } else {
            status.textContent = `✗ ${json.error}`;
            status.style.color = "#f43f5e";
        }
    } catch (err) {
        status.textContent = "✗ Subscription failed";
        status.style.color = "#f43f5e";
    }
}

// ══════════════════════════════════════════════════════════════
// Transactions Table (with Feature 3: Flag button)
// ══════════════════════════════════════════════════════════════
async function loadTransactions() {
    const res = await fetch("/api/transactions?limit=100");
    const json = await res.json();
    if (!json.success) return;
    allTransactions = json.data;
    renderTransactions();
}

function renderTransactions() {
    const tbody = document.getElementById("txn-tbody");
    let filtered = allTransactions;

    if (currentFilter === "fraud") {
        filtered = allTransactions.filter(t => t.is_fraudulent === 1);
    } else if (currentFilter === "clean") {
        filtered = allTransactions.filter(t => t.is_fraudulent === 0);
    }

    // Apply threshold filter: highlight based on current sensitivity
    if (currentFilter === "all") {
        // Threshold slider affects which transactions appear "suspicious"
        filtered = filtered.map(t => ({
            ...t,
            _thresholdFlagged: Math.max(t.sender_risk || 0, t.receiver_risk || 0) >= currentThreshold
        }));
    }

    if (filtered.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="loading-placeholder">No transactions found</td></tr>';
        return;
    }

    tbody.innerHTML = filtered.slice(0, 50).map(t => {
        const maxRisk = Math.max(t.sender_risk || 0, t.receiver_risk || 0);
        const riskClass = maxRisk >= 70 ? "risk-high" : maxRisk >= 40 ? "risk-medium" : "risk-low";
        const rowClass = t.is_fraudulent ? "row-fraud" : "";
        const statusBadge = t.is_fraudulent
            ? '<span class="status-badge status-fraud">⚠ Fraud</span>'
            : '<span class="status-badge status-clean">✓ Clean</span>';
        const time = formatTime(t.timestamp);
        const flagBtn = t.is_fraudulent
            ? '<button class="btn-flag flagged" disabled>🚩 Flagged</button>'
            : `<button class="btn-flag" onclick="reportTransaction('${t.txn_id}', this)">⚠ Flag</button>`;

        return `<tr class="${rowClass}">
            <td style="font-family:monospace;font-size:0.7rem;color:var(--text-muted)">${t.txn_id.substring(0, 16)}</td>
            <td title="${t.from_account}" style="cursor:pointer" onclick="investigateAccount('${t.from_account}')">${t.sender_name || t.from_account.substring(0, 12)}</td>
            <td title="${t.to_account}" style="cursor:pointer" onclick="investigateAccount('${t.to_account}')">${t.receiver_name || t.to_account.substring(0, 12)}</td>
            <td style="font-weight:600">$${Number(t.amount).toLocaleString(undefined, {minimumFractionDigits: 2})}</td>
            <td style="color:var(--text-secondary);font-size:0.72rem">${time}</td>
            <td><span class="risk-badge ${riskClass}">${maxRisk.toFixed(0)}</span></td>
            <td>${statusBadge}</td>
            <td>${flagBtn}</td>
        </tr>`;
    }).join("");
}

function filterTxns(filter) {
    currentFilter = filter;
    document.querySelectorAll(".filter-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.filter === filter);
    });
    renderTransactions();
}

function formatTime(ts) {
    try {
        const d = new Date(ts);
        return d.toLocaleDateString("en-US", { month: "short", day: "numeric" }) +
            " " + d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" });
    } catch {
        return ts;
    }
}

// ── Graph Visualization (D3.js) with Feature 5 Click handler ───
async function loadGraph() {
    const res = await fetch("/api/graph");
    const json = await res.json();
    if (!json.success) return;
    renderGraph(json.data);
}

function renderGraph(data) {
    const container = document.getElementById("graph-container");
    const svg = d3.select("#graph-svg");
    svg.selectAll("*").remove();

    const width = container.clientWidth;
    const height = container.clientHeight || 380;

    svg.attr("viewBox", `0 0 ${width} ${height}`);

    if (!data.nodes.length) {
        svg.append("text")
            .attr("x", width / 2).attr("y", height / 2)
            .attr("text-anchor", "middle")
            .attr("fill", "#64748b")
            .text("No graph data available");
        return;
    }

    const colorScale = (node) => {
        if (node.is_suspicious && node.fraud_count > 2) return "#f43f5e";
        if (node.is_suspicious) return "#f59e0b";
        return "#10b981";
    };

    const sizeScale = d3.scaleSqrt()
        .domain([0, d3.max(data.nodes, d => d.degree)])
        .range([3, 14]);

    svg.append("defs").append("marker")
        .attr("id", "arrow")
        .attr("viewBox", "0 -5 10 10")
        .attr("refX", 20).attr("refY", 0)
        .attr("markerWidth", 6).attr("markerHeight", 6)
        .attr("orient", "auto")
        .append("path")
        .attr("fill", "rgba(99,102,241,0.3)")
        .attr("d", "M0,-4L8,0L0,4");

    const g = svg.append("g");

    svg.call(d3.zoom()
        .scaleExtent([0.3, 5])
        .on("zoom", (event) => g.attr("transform", event.transform))
    );

    const link = g.append("g")
        .selectAll("line")
        .data(data.edges)
        .join("line")
        .attr("stroke", d => d.is_fraud ? "rgba(244,63,94,0.3)" : "rgba(99,102,241,0.12)")
        .attr("stroke-width", d => Math.min(d.count, 4) * 0.5 + 0.5)
        .attr("marker-end", "url(#arrow)");

    const node = g.append("g")
        .selectAll("circle")
        .data(data.nodes)
        .join("circle")
        .attr("r", d => sizeScale(d.degree))
        .attr("fill", d => colorScale(d))
        .attr("stroke", d => d.is_suspicious ? "rgba(244,63,94,0.5)" : "rgba(255,255,255,0.1)")
        .attr("stroke-width", d => d.is_suspicious ? 2 : 0.5)
        .style("cursor", "pointer")
        .style("filter", d => d.is_suspicious ? "drop-shadow(0 0 4px rgba(244,63,94,0.4))" : "none")
        .call(drag(graphSimulation));

    // Tooltip on hover
    const tooltip = document.getElementById("graph-tooltip");

    node.on("mouseover", (event, d) => {
        tooltip.style.opacity = 1;
        tooltip.innerHTML = `
            <strong>${d.id}</strong><br>
            Degree: ${d.degree} · Community: ${d.community}<br>
            Out: $${d.out_amount.toLocaleString()} · In: $${d.in_amount.toLocaleString()}<br>
            Risk: <strong style="color:${colorScale(d)}">${(d.risk_score || 0).toFixed(1)}</strong>
            ${d.is_suspicious ? '<br><span style="color:#f43f5e">⚠ Suspicious Activity</span>' : ''}
            <br><em style="color:#6366f1;font-size:0.65rem">Click to investigate →</em>
        `;
    }).on("mousemove", (event) => {
        tooltip.style.left = event.clientX + 12 + "px";
        tooltip.style.top = event.clientY - 10 + "px";
    }).on("mouseout", () => {
        tooltip.style.opacity = 0;
    });

    // Feature 5: Click to investigate
    node.on("click", (event, d) => {
        event.stopPropagation();
        investigateAccount(d.id);
    });

    graphSimulation = d3.forceSimulation(data.nodes)
        .force("link", d3.forceLink(data.edges).id(d => d.id).distance(60).strength(0.3))
        .force("charge", d3.forceManyBody().strength(-80).distanceMax(300))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide().radius(d => sizeScale(d.degree) + 2))
        .on("tick", () => {
            link.attr("x1", d => d.source.x).attr("y1", d => d.source.y)
                .attr("x2", d => d.target.x).attr("y2", d => d.target.y);
            node.attr("cx", d => d.x).attr("cy", d => d.y);
        });

    function drag(simulation) {
        return d3.drag()
            .on("start", (event, d) => {
                if (!event.active) graphSimulation.alphaTarget(0.3).restart();
                d.fx = d.x; d.fy = d.y;
            })
            .on("drag", (event, d) => { d.fx = event.x; d.fy = event.y; })
            .on("end", (event, d) => {
                if (!event.active) graphSimulation.alphaTarget(0);
                d.fx = null; d.fy = null;
            });
    }
}

// ── Alerts Feed ────────────────────────────────────────────────
async function loadAlerts() {
    const res = await fetch("/api/alerts");
    const json = await res.json();
    if (!json.success) return;

    const list = document.getElementById("alerts-list");
    const countBadge = document.getElementById("alert-count");
    const alerts = json.data;
    countBadge.textContent = alerts.length;

    if (alerts.length === 0) {
        list.innerHTML = '<div class="loading-placeholder">No alerts — system clean</div>';
        return;
    }

    list.innerHTML = alerts.slice(0, 20).map(a => `
        <div class="alert-item">
            <div class="alert-severity severity-${a.severity}"></div>
            <div class="alert-body">
                <div class="alert-title">${a.alert_type.replace(/_/g, " ").toUpperCase()} — ${a.severity.toUpperCase()}</div>
                <div class="alert-desc">${a.description}</div>
                <div class="alert-time">${a.holder_name || a.account_id} · ${formatTime(a.created_at)}</div>
            </div>
        </div>
    `).join("");
}

// ── Model Metrics (Chart.js) ───────────────────────────────────
async function loadMetrics() {
    const res = await fetch("/api/metrics");
    const json = await res.json();
    if (!json.success) return;

    const m = json.data.model_metrics;
    const p = json.data.patterns;
    const g = json.data.graph_info;

    document.getElementById("metric-accuracy").textContent = (m.accuracy || 0) + "%";
    document.getElementById("metric-precision").textContent = (m.precision || 0) + "%";
    document.getElementById("metric-recall").textContent = (m.recall || 0) + "%";
    document.getElementById("metric-f1").textContent = (m.f1_score || 0) + "%";

    createDoughnut("chart-accuracy", m.accuracy || 0, "#6366f1");
    createDoughnut("chart-precision", m.precision || 0, "#10b981");
    createDoughnut("chart-recall", m.recall || 0, "#f59e0b");
    createDoughnut("chart-f1", m.f1_score || 0, "#06b6d4");

    document.getElementById("cm-tn").textContent = m.true_negatives ?? "—";
    document.getElementById("cm-fp").textContent = m.false_positives ?? "—";
    document.getElementById("cm-fn").textContent = m.false_negatives ?? "—";
    document.getElementById("cm-tp").textContent = m.true_positives ?? "—";

    document.getElementById("pattern-cycles").textContent = p.cycles_found || 0;
    document.getElementById("pattern-fanout").textContent = p.fan_out_patterns || 0;
    document.getElementById("pattern-nodes").textContent = g.nodes || 0;
    document.getElementById("pattern-edges").textContent = g.edges || 0;
}

function createDoughnut(canvasId, value, color) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    if (doughnutCharts[canvasId]) doughnutCharts[canvasId].destroy();

    doughnutCharts[canvasId] = new Chart(canvas.getContext("2d"), {
        type: "doughnut",
        data: {
            datasets: [{
                data: [value, 100 - value],
                backgroundColor: [color, "rgba(255,255,255,0.05)"],
                borderWidth: 0, cutout: "78%"
            }]
        },
        options: {
            responsive: true, maintainAspectRatio: true,
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            animation: { animateRotate: true, duration: 1200, easing: "easeOutQuart" }
        }
    });
}

// ── Risk Distribution Chart ────────────────────────────────────
async function loadRiskDistribution() {
    const res = await fetch("/api/risk-distribution");
    const json = await res.json();
    if (!json.success) return;

    const d = json.data;
    const labels = Object.keys(d);
    const values = Object.values(d);
    const colors = ["#10b981", "#06b6d4", "#f59e0b", "#f97316", "#f43f5e"];

    const canvas = document.getElementById("chart-risk-dist");
    if (!canvas) return;
    if (riskDistChart) riskDistChart.destroy();

    riskDistChart = new Chart(canvas.getContext("2d"), {
        type: "bar",
        data: {
            labels,
            datasets: [{
                label: "Accounts",
                data: values,
                backgroundColor: colors.map(c => c + "33"),
                borderColor: colors,
                borderWidth: 1.5, borderRadius: 6, borderSkipped: false
            }]
        },
        options: {
            responsive: true, maintainAspectRatio: true,
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: "rgba(17,24,39,0.9)", titleColor: "#f1f5f9",
                    bodyColor: "#94a3b8", borderColor: "rgba(99,102,241,0.2)",
                    borderWidth: 1, padding: 10, cornerRadius: 8
                }
            },
            scales: {
                x: { grid: { display: false }, ticks: { color: "#64748b", font: { size: 10 } } },
                y: { grid: { color: "rgba(255,255,255,0.04)" }, ticks: { color: "#64748b", font: { size: 10 } } }
            },
            animation: { duration: 1000, easing: "easeOutQuart" }
        }
    });
}

// ── Real-Time Scan ─────────────────────────────────────────────
async function runScan() {
    const btn = document.getElementById("btn-scan");
    btn.disabled = true;
    btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="spin">
        <path d="M21 12a9 9 0 11-6.22-8.56"/>
        <path d="M21 3v5h-5"/>
    </svg> Scanning...`;
    updateStatus("scanning", "Running Fraud Scan...");

    try {
        const res = await fetch("/api/scan", { method: "POST" });
        const json = await res.json();
        if (json.success) {
            await loadDashboard();
            updateStatus("online", "Scan Complete — System Active");
        }
    } catch (err) {
        console.error("Scan error:", err);
        updateStatus("error", "Scan Failed");
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 12a9 9 0 11-6.22-8.56"/>
            <path d="M21 3v5h-5"/>
        </svg> Run Scan`;
    }
}

// ── CSS Animation for Spin ─────────────────────────────────────
const style = document.createElement("style");
style.textContent = `
    .spin { animation: spin 1s linear infinite; }
`;
document.head.appendChild(style);

// ══════════════════════════════════════════════════════════════
// FEATURE 11: Explainable AI Chatbot Widget
// ══════════════════════════════════════════════════════════════
const chatToggle = document.getElementById('xai-chat-toggle');
const chatWindow = document.getElementById('xai-chat-window');
const chatClose = document.getElementById('xai-chat-close');
const chatForm = document.getElementById('xai-chat-form');
const chatInput = document.getElementById('xai-chat-input');
const chatMessages = document.getElementById('xai-chat-messages');
const chatSendBtn = document.getElementById('xai-chat-send');

if (chatToggle && chatWindow && chatClose) {
    chatToggle.addEventListener('click', () => {
        chatWindow.classList.remove('hidden');
        chatInput.focus();
    });

    chatClose.addEventListener('click', () => {
        chatWindow.classList.add('hidden');
    });
}

function appendChatMessage(text, sender) {
    const msgDiv = document.createElement('div');
    msgDiv.className = `chat-message ${sender}`;
    if (sender === 'bot' && text === 'typing') {
        msgDiv.id = 'typing-indicator-msg';
        msgDiv.innerHTML = '<div class="typing-indicator"><span></span><span></span><span></span></div>';
    } else {
        const safeText = text.replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\n/g, "<br>");
        msgDiv.innerHTML = safeText;
    }
    chatMessages.appendChild(msgDiv);
    chatMessages.scrollTop = chatMessages.scrollHeight;
}

if (chatForm) {
    chatForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const userInput = chatInput.value.trim();
        if (!userInput) return;

        appendChatMessage(userInput, 'user');
        chatInput.value = '';
        chatSendBtn.disabled = true;

        appendChatMessage('typing', 'bot');

        try {
            const res = await fetch("/api/xai-chat", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: userInput })
            });
            const json = await res.json();
            
            const typingMsg = document.getElementById('typing-indicator-msg');
            if (typingMsg) typingMsg.remove();

            if (json.success && json.data) {
                appendChatMessage(json.data.reply, 'bot');
            } else {
                appendChatMessage("⚠ Error: " + (json.error || "Could not analyze the input."), 'bot');
            }
        } catch (err) {
            const typingMsg = document.getElementById('typing-indicator-msg');
            if (typingMsg) typingMsg.remove();
            appendChatMessage("✗ Network error. Could not connect to AI backend.", 'bot');
        } finally {
            chatSendBtn.disabled = false;
            chatInput.focus();
        }
    });
}

// ══════════════════════════════════════════════════════════════
// FEATURE 12: Report Fraud
// ══════════════════════════════════════════════════════════════
async function reportFraud() {
    const inputField = document.getElementById("report-entity");
    const resultDiv = document.getElementById("report-result");
    const val = inputField.value.trim();

    if (!val) {
        resultDiv.style.display = "block";
        resultDiv.innerHTML = '<span class="status-badge status-warning">⚠ Please provide an ID or URL</span>';
        return;
    }

    resultDiv.style.display = "block";
    resultDiv.innerHTML = '<span class="status-badge status-clean">⏳ Saving to Database...</span>';

    try {
        const res = await fetch("/api/report-fraud", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ entity: val })
        });
        const json = await res.json();
        
        if (json.success) {
            resultDiv.innerHTML = `<span class="status-badge status-fraud">🚨 ${json.data.message}</span>`;
            inputField.value = "";
        } else {
            resultDiv.innerHTML = `<span class="status-badge status-warning">⚠ Error: ${json.error}</span>`;
        }
    } catch(err) {
        resultDiv.innerHTML = '<span class="status-badge status-fraud">💥 Network Error</span>';
    }
}
