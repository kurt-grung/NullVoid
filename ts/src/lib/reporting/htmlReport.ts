/**
 * HTML report generator for scan results.
 */

import type { ScanResult, Threat } from '../../types/core';

const SEVERITY_CLASS: Record<string, string> = {
  CRITICAL: 'severity-critical',
  HIGH: 'severity-high',
  MEDIUM: 'severity-medium',
  LOW: 'severity-low',
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function formatThreatRow(t: Threat): string {
  const cls = SEVERITY_CLASS[t.severity] ?? '';
  const confidence =
    t.confidence != null ? `${Math.round(t.confidence * (t.confidence <= 1 ? 100 : 1))}%` : '—';
  const topFactors = Array.isArray((t as { topFactors?: unknown[] }).topFactors)
    ? ((t as { topFactors?: string[] }).topFactors ?? []).slice(0, 3)
    : [];
  const factorsHtml =
    topFactors.length > 0
      ? `<div class="muted small">Top factors: ${topFactors.map((f) => escapeHtml(String(f))).join(' · ')}</div>`
      : '';
  const location = t.filePath
    ? `${escapeHtml(t.filePath)}${t.lineNumber ? `:${t.lineNumber}` : ''}`
    : '—';
  return `<tr class="${cls}">
  <td><span class="badge">${escapeHtml(t.severity)}</span></td>
  <td><div>${escapeHtml(t.message)}</div><div class="mono muted small">${escapeHtml(t.type)}</div>${factorsHtml}</td>
  <td class="mono muted small">${location}</td>
  <td class="num">${confidence}</td>
</tr>`;
}

function getSoc2Controls(threatType: string): string[] {
  if (
    threatType.includes('DATA_EXFILTRATION') ||
    threatType.includes('PATH_TRAVERSAL') ||
    threatType.includes('WALLET_')
  ) {
    return ['CC6.1'];
  }
  if (
    threatType.includes('CRYPTO_MINING') ||
    threatType.includes('TIMEOUT') ||
    threatType.includes('MEMORY') ||
    threatType.includes('SANDBOX_')
  ) {
    return ['CC9.1'];
  }
  return ['CC7.1'];
}

function getIsoControls(threatType: string): string[] {
  if (threatType.includes('DEPENDENCY_CONFUSION') || threatType.includes('SUPPLY_CHAIN')) {
    return ['A.15.2.1'];
  }
  if (threatType.includes('MALICIOUS') || threatType.includes('OBFUSCATED')) {
    return ['A.12.2.1'];
  }
  if (threatType.includes('DATA_EXFILTRATION') || threatType.includes('PATH_TRAVERSAL')) {
    return ['A.9.4.1'];
  }
  return ['A.14.2.1'];
}

function getComplianceSection(compliance: 'soc2' | 'iso27001', threats: Threat[]): string {
  const threatTypes = [...new Set(threats.map((t) => t.type))];
  if (compliance === 'soc2') {
    const rows = threatTypes
      .map((tt) => {
        const controls = getSoc2Controls(tt);
        return `<tr><td>${escapeHtml(tt)}</td><td>${controls.includes('CC6.1') ? '✓' : ''}</td><td>${controls.includes('CC7.1') ? '✓' : ''}</td><td>${controls.includes('CC9.1') ? '✓' : ''}</td></tr>`;
      })
      .join('');
    return `
<section class="compliance">
  <h2>SOC 2 Control Mapping</h2>
  <table>
    <thead><tr><th>Threat Type</th><th>CC6.1</th><th>CC7.1</th><th>CC9.1</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <p>This scan maps threat classes to SOC 2 CC6.1 (logical access), CC7.1 (security monitoring), and CC9.1 (availability/capacity).</p>
</section>`;
  }
  if (compliance === 'iso27001') {
    const rows = threatTypes
      .map((tt) => {
        const controls = getIsoControls(tt);
        return `<tr><td>${escapeHtml(tt)}</td><td>${controls.includes('A.15.2.1') ? '✓' : ''}</td><td>${controls.includes('A.12.2.1') ? '✓' : ''}</td><td>${controls.includes('A.9.4.1') ? '✓' : ''}</td><td>${controls.includes('A.14.2.1') ? '✓' : ''}</td></tr>`;
      })
      .join('');
    return `
<section class="compliance">
  <h2>ISO 27001 Control Mapping</h2>
  <table>
    <thead><tr><th>Threat Type</th><th>A.15.2.1</th><th>A.12.2.1</th><th>A.9.4.1</th><th>A.14.2.1</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <p>This scan maps threat classes to ISO 27001 A.15.2.1, A.12.2.1, A.9.4.1, and A.14.2.1 controls.</p>
</section>`;
  }
  return '';
}

const STYLES = `
    * { box-sizing: border-box; }
    html { color-scheme: dark; }
    body {
      margin: 0; background: #000; color: #fff;
      font-family: 'Geist', 'Söhne', system-ui, -apple-system, 'Segoe UI', sans-serif;
      font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 960px; margin: 0 auto; padding: 3rem 1.5rem 4rem; }
    .mono { font-family: 'Geist Mono', ui-monospace, SFMono-Regular, Menlo, monospace; }
    .muted { color: #9ca3af; }
    .small { font-size: 12px; }
    .brand { font-weight: 500; letter-spacing: -0.01em; color: #fff; }
    .eyebrow { margin-top: 2.5rem; color: #9ca3af; }
    h1 { margin: 0.25rem 0 0; font-size: 2.25rem; line-height: 1.15; font-weight: 500; letter-spacing: -0.025em; word-break: break-all; }
    h2 { margin: 0 0 1.25rem; font-size: 1rem; font-weight: 500; }
    .lead { margin-top: 0.5rem; color: #9ca3af; }
    .stats {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin-top: 2rem;
      border: 1px solid rgba(255,255,255,0.1); background: rgba(255,255,255,0.03); border-radius: 1rem; overflow: hidden;
    }
    .stats > div { padding: 1.5rem; box-shadow: -1px 0 0 rgba(255,255,255,0.1), 0 -1px 0 rgba(255,255,255,0.1); }
    .stat-value { font-size: 1.875rem; font-weight: 500; letter-spacing: -0.025em; font-variant-numeric: tabular-nums; }
    .stat-label { margin-top: 0.25rem; color: #9ca3af; }
    .panel { margin-top: 1.5rem; padding: 1.5rem; border: 1px solid rgba(255,255,255,0.1); background: rgba(255,255,255,0.03); border-radius: 1rem; }
    .panel p { margin: 1rem 0 0; color: #9ca3af; font-size: 12px; }
    .bars { display: grid; gap: 1rem; }
    .bar-row { display: flex; justify-content: space-between; margin-bottom: 0.375rem; }
    .bar { height: 6px; border-radius: 9999px; background: rgba(255,255,255,0.06); overflow: hidden; }
    .bar > span { display: block; height: 100%; border-radius: 9999px; background: rgba(255,255,255,0.7); }
    .table-wrap { margin-top: 1rem; border: 1px solid rgba(255,255,255,0.1); border-radius: 1rem; overflow-x: auto; }
    .panel .table-wrap { margin-top: 0; }
    table { width: 100%; border-collapse: collapse; }
    th { text-align: left; font-weight: 500; color: #9ca3af; background: rgba(255,255,255,0.03); padding: 0.75rem 1rem; white-space: nowrap; }
    td { padding: 0.75rem 1rem; border-top: 1px solid rgba(255,255,255,0.06); vertical-align: top; }
    td.num { text-align: right; font-variant-numeric: tabular-nums; }
    .badge {
      display: inline-block; padding: 0.125rem 0.5rem; border-radius: 0.375rem; border: 1px solid rgba(255,255,255,0.15);
      background: rgba(255,255,255,0.05); color: #d4d4d4; font-size: 11px; font-weight: 500; letter-spacing: 0.025em;
    }
    .severity-critical .badge { color: #f87171; background: rgba(239,68,68,0.1); border-color: rgba(239,68,68,0.3); }
    .severity-high .badge { color: #fdba74; background: rgba(249,115,22,0.1); border-color: rgba(249,115,22,0.3); }
    .severity-medium .badge { color: #fef08a; background: rgba(234,179,8,0.1); border-color: rgba(234,179,8,0.3); }
    .section-title { margin-top: 2.5rem; }
    .no-threats { margin-top: 1rem; padding: 2rem; text-align: center; border: 1px solid rgba(16,185,129,0.25); background: rgba(16,185,129,0.05); border-radius: 1rem; }
    .no-threats strong { display: block; color: #6ee7b7; font-weight: 500; }
    .compliance td:not(:first-child), .compliance th:not(:first-child) { text-align: center; }
    footer { margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid rgba(255,255,255,0.1); color: #6b7280; font-size: 12px; display: flex; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
    footer a { color: inherit; }
    @media (max-width: 640px) { h1 { font-size: 1.875rem; } .wrap { padding-top: 2rem; } }
    @media print {
      html { color-scheme: light; }
      body { background: #fff; color: #000; }
      .muted, .stat-label, th, footer, .eyebrow, .panel p { color: #555; }
      .stats, .panel, .table-wrap, .no-threats { border-color: #ddd; background: none; }
      .stats > div { box-shadow: -1px 0 0 #ddd, 0 -1px 0 #ddd; }
      td { border-color: #eee; }
      th { background: #f5f5f5; }
      .bar { background: #eee; } .bar > span { background: #555; }
      .badge, .severity-critical .badge, .severity-high .badge, .severity-medium .badge { background: none; color: #000; border-color: #999; }
      .no-threats strong { color: #065f46; }
    }`;

function formatScanTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function formatDuration(ms: number | undefined): string {
  if (ms == null) return '—';
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function generateHtmlReport(
  result: ScanResult,
  options?: { compliance?: 'soc2' | 'iso27001' }
): string {
  const { threats, summary, riskAssessment, metadata } = result;
  const target = (metadata?.['target'] as string) ?? 'unknown';
  const scanTime = (metadata?.['scanTime'] as string) ?? new Date().toISOString();

  const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const threatRows = [...threats]
    .sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9))
    .map(formatThreatRow)
    .join('');

  const pct = (v: number) => `${(Number(v) * 100).toFixed(1)}%`;
  const riskSection = riskAssessment
    ? `
  <section class="panel risk">
    <h2>Risk assessment</h2>
    <div class="bars">
      <div>
        <div class="bar-row"><span>Overall</span><span class="mono">${pct(riskAssessment.overall)}</span></div>
        <div class="bar"><span style="width:${Math.min(100, riskAssessment.overall * 100)}%"></span></div>
      </div>
      ${
        riskAssessment.byCategory
          ? Object.entries(riskAssessment.byCategory)
              .map(
                ([k, v]) => `
      <div>
        <div class="bar-row"><span class="muted">${escapeHtml(k.charAt(0).toUpperCase() + k.slice(1))}</span><span class="mono">${pct(Number(v))}</span></div>
        <div class="bar"><span style="width:${Math.min(100, Number(v) * 100)}%"></span></div>
      </div>`
              )
              .join('')
          : ''
      }
    </div>
  </section>`
    : '';

  const complianceSection = options?.compliance
    ? getComplianceSection(options.compliance, threats)
        .replace('<section class="compliance">', '<section class="panel compliance">')
        .replace(/<h2>([^<]+)<\/h2>\s*<table>/, '<h2>$1</h2>\n  <div class="table-wrap"><table>')
        .replace('</table>', '</table></div>')
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NullVoid Security Scan - ${escapeHtml(target)}</title>
  <style>${STYLES}
  </style>
</head>
<body>
  <main class="wrap">
    <div class="brand">NullVoid</div>
    <div class="eyebrow">Security scan report</div>
    <h1 class="mono">${escapeHtml(target === '.' || target === './' ? 'Working directory' : target)}</h1>
    <p class="lead">Scanned ${escapeHtml(formatScanTime(scanTime))}</p>

    <div class="stats summary">
      <div><div class="stat-value">${summary.threatsFound}</div><div class="stat-label">Threats</div></div>
      <div><div class="stat-value">${summary.totalPackages}</div><div class="stat-label">Packages</div></div>
      <div><div class="stat-value">${summary.totalFiles}</div><div class="stat-label">Files</div></div>
      <div><div class="stat-value">${formatDuration(summary.scanDuration)}</div><div class="stat-label">Duration</div></div>
      ${riskAssessment ? `<div><div class="stat-value">${(riskAssessment.overall * 100).toFixed(0)}%</div><div class="stat-label">Risk score</div></div>` : ''}
    </div>
    ${riskSection}

    <h2 class="section-title">Threats (${threats.length})</h2>
    ${
      threats.length === 0
        ? '<div class="no-threats"><strong>No threats found</strong><span class="muted">Nothing at or above the reported severity in this scan.</span></div>'
        : `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th style="text-align:right">Confidence</th></tr></thead>
        <tbody>${threatRows}</tbody>
      </table>
    </div>`
    }
    ${complianceSection}

    <footer>
      <span>Generated by NullVoid</span>
      <a href="https://github.com/kurt-grung/NullVoid">github.com/kurt-grung/NullVoid</a>
    </footer>
  </main>
</body>
</html>`;
}
