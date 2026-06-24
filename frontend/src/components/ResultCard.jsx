import React from 'react'

const RISK_CONFIG = {
  SAFE: {
    bg: 'bg-safe-bg',
    color: 'text-safe-dark',
    border: 'border-safe-border',
    dot: 'bg-safe',
  },
  SUSPICIOUS: {
    bg: 'bg-suspicious-bg',
    color: 'text-suspicious-dark',
    border: 'border-suspicious-border',
    dot: 'bg-suspicious',
  },
  'HIGH RISK': {
    bg: 'bg-high-risk-bg',
    color: 'text-high-risk',
    border: 'border-high-risk-border',
    dot: 'bg-high-risk',
  },
  CRITICAL: {
    bg: 'bg-critical-bg',
    color: 'text-critical-dark',
    border: 'border-critical-border',
    dot: 'bg-critical',
  },
}

export default function ResultCard({ result, agentStatuses, onReset }) {
  if (!result) return null

  const riskLevel = result.risk_level || 'SUSPICIOUS'
  const config = RISK_CONFIG[riskLevel] || RISK_CONFIG.SUSPICIOUS
  const score = result.total_score || 0
  const confidence = result.confidence || 0
  const whatWeFound = result.what_we_found || []
  const whyDangerous = result.why_dangerous || ''
  const whatToDo = result.what_to_do || []

  const exportPDF = async () => {
    // Load jsPDF from CDN if not available
    if (!window.jspdf) {
      await new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = 'https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js';
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
      });
    }

    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'mm', format: 'a4' });
    const pageW = 210;
    const margin = 20;
    const contentW = pageW - margin * 2;
    let y = 0;

    const checkNewPage = (neededSpace) => {
      if (y + neededSpace > 265) {
        doc.addPage();
        y = 20;
      }
    };

    // DARK BLUE HEADER BAR
    doc.setFillColor(30, 58, 95);
    doc.rect(0, 0, pageW, 40, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(22);
    doc.setFont('helvetica', 'bold');
    doc.text('PHALANX AI', pageW / 2, 14, { align: 'center' });
    doc.setFontSize(11);
    doc.setFont('helvetica', 'normal');
    doc.text('Phishing Threat Analysis Report', pageW / 2, 23, { align: 'center' });
    doc.setFontSize(9);
    doc.text(new Date().toLocaleString(), pageW / 2, 31, { align: 'center' });
    y = 52;

    // RISK SCORE
    const level = result?.risk_level || 'UNKNOWN';
    const riskScore = result?.risk_score || result?.total_score || 0;
    const riskColor =
      level === 'CRITICAL'   ? [153, 27, 27] :
      level === 'HIGH RISK'  ? [194, 65, 12] :
      level === 'SUSPICIOUS' ? [180, 83, 9]  : [21, 128, 61];

    doc.setTextColor(150, 150, 150);
    doc.setFontSize(8);
    doc.setFont('helvetica', 'bold');
    doc.text('THREAT ASSESSMENT', margin, y);
    y += 10;

    doc.setTextColor(...riskColor);
    doc.setFontSize(34);
    doc.setFont('helvetica', 'bold');
    doc.text(`${riskScore}/100`, margin, y);
    y += 14;

    doc.setFontSize(13);
    doc.text(level, margin, y);
    y += 10;

    doc.setTextColor(100, 100, 100);
    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.text(`Confidence: ${result?.confidence || 0}%`, margin, y);
    y += 9;

    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.5);
    doc.line(margin, y, pageW - margin, y);
    y += 12;

    // AGENT TABLE
    checkNewPage(60);
    doc.setTextColor(30, 58, 95);
    doc.setFontSize(12);
    doc.setFont('helvetica', 'bold');
    doc.text('Agent Analysis Summary', margin, y);
    y += 7;

    const agentList = Object.entries(agentStatuses || {})
      .filter(([name]) => name !== 'system');
    const colW = [55, 25, contentW - 80];

    doc.setFillColor(30, 58, 95);
    doc.rect(margin, y, contentW, 8, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(9);
    doc.setFont('helvetica', 'bold');
    let cx = margin + 3;
    ['Agent', 'Status', 'Finding'].forEach((h, i) => {
      doc.text(h, cx, y + 5.5);
      cx += colW[i];
    });
    y += 8;

    agentList.forEach(([name, data], idx) => {
      checkNewPage(12);
      if (idx % 2 === 0) {
        doc.setFillColor(248, 250, 252);
        doc.rect(margin, y, contentW, 10, 'F');
      }
      doc.setDrawColor(226, 232, 240);
      doc.setLineWidth(0.3);
      doc.rect(margin, y, contentW, 10);
      doc.setTextColor(15, 23, 42);
      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      cx = margin + 3;
      doc.text(name.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase()), cx, y + 6.5);
      cx += colW[0];
      doc.setTextColor(21, 128, 61);
      doc.text('Done', cx, y + 6.5);
      cx += colW[1];
      doc.setTextColor(71, 85, 105);
      doc.text((data.finding || '').substring(0, 55), cx, y + 6.5);
      y += 10;
    });
    y += 10;

    // FINDINGS
    if (result?.what_we_found?.length > 0) {
      checkNewPage(20);
      doc.setTextColor(30, 58, 95);
      doc.setFontSize(12);
      doc.setFont('helvetica', 'bold');
      doc.text('Detected Threats', margin, y);
      y += 8;
      result.what_we_found.forEach(f => {
        checkNewPage(10);
        doc.setFillColor(220, 38, 38);
        doc.circle(margin + 2, y - 1.5, 1.5, 'F');
        doc.setTextColor(15, 23, 42);
        doc.setFontSize(10);
        doc.setFont('helvetica', 'normal');
        const lines = doc.splitTextToSize(f, contentW - 8);
        doc.text(lines, margin + 7, y);
        y += lines.length * 6 + 2;
      });
      y += 5;
    }

    // WHY DANGEROUS
    if (result?.why_dangerous) {
      checkNewPage(30);
      doc.setTextColor(30, 58, 95);
      doc.setFontSize(12);
      doc.setFont('helvetica', 'bold');
      doc.text("Why It's Dangerous", margin, y);
      y += 8;
      doc.setTextColor(71, 85, 105);
      doc.setFontSize(10);
      doc.setFont('helvetica', 'normal');
      const lines = doc.splitTextToSize(result.why_dangerous, contentW);
      doc.text(lines, margin, y);
      y += lines.length * 6 + 10;
    }

    // RECOMMENDATIONS
    if (result?.what_to_do?.length > 0) {
      checkNewPage(20);
      doc.setTextColor(30, 58, 95);
      doc.setFontSize(12);
      doc.setFont('helvetica', 'bold');
      doc.text('Recommended Actions', margin, y);
      y += 8;
      result.what_to_do.forEach((rec, idx) => {
        checkNewPage(12);
        doc.setTextColor(37, 99, 235);
        doc.setFontSize(10);
        doc.setFont('helvetica', 'bold');
        doc.text(`${idx + 1}.`, margin, y);
        doc.setTextColor(15, 23, 42);
        doc.setFont('helvetica', 'normal');
        const lines = doc.splitTextToSize(rec, contentW - 8);
        doc.text(lines, margin + 7, y);
        y += lines.length * 6 + 3;
      });
    }

    // FOOTER
    const totalPages = doc.getNumberOfPages();
    for (let i = 1; i <= totalPages; i++) {
      doc.setPage(i);
      doc.setDrawColor(226, 232, 240);
      doc.setLineWidth(0.5);
      doc.line(20, 277, 190, 277);
      doc.setTextColor(148, 163, 184);
      doc.setFontSize(8);
      doc.setFont('helvetica', 'normal');
      doc.text(
        'Generated by Phalanx AI — Multi-Agent Defense System',
        20, 284
      );
      doc.setFont('helvetica', 'bold');
      doc.text('CONFIDENTIAL', 190, 284, { align: 'right' });
      doc.setFont('helvetica', 'normal');
      doc.text(`Page ${i} of ${totalPages}`, 105, 284, { align: 'center' });
    }

    doc.save(`Phalanx_AI_Report_${Date.now()}.pdf`);
  };

  return (
    <div className="mx-auto animate-scale-in max-w-[640px] pt-24">
      {/* Main Card */}
      <div className="bg-white border border-border rounded-2xl overflow-hidden">
        {/* ── Result Header ── */}
        <div className="p-8 border-b border-border text-center">
          {/* Risk badge */}
          <span
            className={`inline-block text-[13px] font-semibold uppercase tracking-wider ${config.color} ${config.bg} border ${config.border} rounded-full px-4 py-1.5`}
          >
            {riskLevel}
          </span>

          {/* Score */}
          <div className="mt-2">
            <span
              className={`text-[64px] font-bold leading-none ${config.color}`}
            >
              {score}
            </span>
            <span className="text-2xl text-text-muted font-normal">/100</span>
          </div>

          {/* Confidence */}
          <div className="text-sm text-text-secondary mt-1">
            {confidence}% confidence
          </div>
        </div>

        {/* ── Section 1: What We Found ── */}
        <div className="px-8 py-6 border-b border-border">
          <div className="text-[11px] font-semibold tracking-widest text-text-muted uppercase mb-3">
            What We Found
          </div>
          {whatWeFound.length > 0 ? (
            <div className="flex flex-col gap-2">
              {whatWeFound.map((finding, i) => (
                <div key={i} className="flex items-start gap-2 text-sm text-text">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 mt-1.5 ${config.dot}`}
                  />
                  <span>{finding}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-text-muted">
              No specific findings detected.
            </p>
          )}
        </div>

        {/* ── Section 2: Why It's Dangerous ── */}
        <div className="px-8 py-6 border-b border-border">
          <div className="text-[11px] font-semibold tracking-widest text-text-muted uppercase mb-3">
            Why It's Dangerous
          </div>
          <p className="text-sm text-text-secondary leading-relaxed">
            {whyDangerous}
          </p>
        </div>

        {/* ── Section 3: What To Do ── */}
        <div className="px-8 py-6 border-b border-border">
          <div className="text-[11px] font-semibold tracking-widest text-text-muted uppercase mb-3">
            What To Do
          </div>
          <ol className="list-none p-0 m-0 flex flex-col gap-1.5">
            {whatToDo.map((step, i) => (
              <li key={i} className="flex items-start gap-2 text-sm text-text leading-relaxed">
                <span className="text-primary font-semibold min-w-[18px]">
                  {i + 1}.
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </div>

        {/* ── Bottom Actions ── */}
        <div className="flex items-center justify-end gap-3 px-8 py-5">
          <button
            id="analyze-another-button"
            onClick={onReset}
            className="h-9 px-4 rounded-lg text-[13px] font-medium text-text-secondary bg-white border border-border cursor-pointer transition-colors duration-150 hover:bg-surface"
          >
            Analyze Another
          </button>
          <button
            id="export-button"
            onClick={exportPDF}
            className="h-9 px-4 rounded-lg text-[13px] font-medium text-white bg-primary border-none cursor-pointer transition-colors duration-150 hover:bg-primary-dark"
          >
            Export Report
          </button>
        </div>
      </div>
    </div>
  )
}
