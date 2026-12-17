"""Incident chart rendering (Matplotlib), PDF post-mortem reports, and CSV exports."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as RLImage,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from utils.file_handler import ensure_directory, resolve_safe_path
from utils.helpers import format_bytes, format_display_timestamp, format_duration, sanitize_csv_cell


# Warm editorial palette — strictly zero blue
CHART_COLORS = {
    "CRITICAL": "#991B1B",
    "ERROR": "#DC2626",
    "WARNING": "#D97706",
    "INFO": "#2F5D50",
    "DEBUG": "#A8A29E",
    "UNKNOWN": "#78614C",
    "ACCENT": "#C2410C",
    "INK": "#1C1917",
    "MUTED": "#57534E",
    "GRID": "#E7E2DA",
    "BG": "#FAF8F4",
}


def generate_incident_chart(
    analysis: dict[str, Any],
    reports_folder: str | Path,
) -> str | None:
    """Render a high-DPI Matplotlib two-panel incident chart and return its filename."""
    dest_dir = ensure_directory(reports_folder)
    filename = f"chart_{analysis['analysis_uid']}.png"
    out_path = resolve_safe_path(dest_dir, filename)

    buckets = analysis.get("severity_buckets") or []
    groups = [
        g
        for g in (analysis.get("event_groups") or [])
        if g.get("level") in ("CRITICAL", "ERROR", "WARNING")
    ][:6]

    fig, axes = plt.subplots(
        1, 2, figsize=(11.2, 4.1), dpi=160, gridspec_kw={"width_ratios": [1.35, 1.0]}
    )
    fig.patch.set_facecolor("#FFFFFF")

    # Left panel: Severity distribution across time buckets (or level totals fallback)
    ax1 = axes[0]
    ax1.set_facecolor(CHART_COLORS["BG"])
    if buckets:
        labels = [b["label"] for b in buckets]
        x = list(range(len(labels)))
        crit = [b.get("CRITICAL", 0) for b in buckets]
        err = [b.get("ERROR", 0) for b in buckets]
        warn = [b.get("WARNING", 0) for b in buckets]
        info = [b.get("INFO", 0) for b in buckets]

        ax1.bar(x, info, color=CHART_COLORS["INFO"], alpha=0.55, label="INFO", width=0.72)
        ax1.bar(x, warn, bottom=info, color=CHART_COLORS["WARNING"], label="WARNING", width=0.72)
        bottom_err = [i + w for i, w in zip(info, warn)]
        ax1.bar(x, err, bottom=bottom_err, color=CHART_COLORS["ERROR"], label="ERROR", width=0.72)
        bottom_crit = [b + e for b, e in zip(bottom_err, err)]
        ax1.bar(x, crit, bottom=bottom_crit, color=CHART_COLORS["CRITICAL"], label="CRITICAL", width=0.72)

        step = max(1, len(labels) // 6)
        ax1.set_xticks(x[::step])
        ax1.set_xticklabels(labels[::step], rotation=22, ha="right", fontsize=8, color=CHART_COLORS["MUTED"])
        ax1.set_title("Event Volume Over Time", fontsize=10.5, fontweight="bold", color=CHART_COLORS["INK"], pad=10)
        ax1.legend(frameon=False, fontsize=8, loc="upper left", ncol=4)
    else:
        levels = ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "UNKNOWN"]
        vals = [
            analysis.get("critical_count", 0),
            analysis.get("error_count", 0),
            analysis.get("warning_count", 0),
            analysis.get("info_count", 0),
            analysis.get("debug_count", 0),
            analysis.get("unknown_count", 0),
        ]
        bar_colors = [CHART_COLORS[lvl] for lvl in levels]
        ax1.bar(levels, vals, color=bar_colors, width=0.58)
        ax1.tick_params(axis="x", labelsize=8, colors=CHART_COLORS["MUTED"])
        ax1.set_title("Severity Breakdown (No Timestamps)", fontsize=10.5, fontweight="bold", color=CHART_COLORS["INK"], pad=10)

    ax1.grid(axis="y", color=CHART_COLORS["GRID"], linestyle="--", linewidth=0.7)
    ax1.set_axisbelow(True)
    for spine in ("top", "right"):
        ax1.spines[spine].set_visible(False)
    ax1.spines["left"].set_color(CHART_COLORS["GRID"])
    ax1.spines["bottom"].set_color(CHART_COLORS["GRID"])
    ax1.tick_params(axis="y", labelsize=8, colors=CHART_COLORS["MUTED"])

    # Right panel: Top recurring warning/error clusters
    ax2 = axes[1]
    ax2.set_facecolor(CHART_COLORS["BG"])
    if groups:
        rev = list(reversed(groups))
        y_pos = list(range(len(rev)))
        counts = [g["count"] for g in rev]
        bar_cols = [CHART_COLORS.get(g["level"], CHART_COLORS["ACCENT"]) for g in rev]
        labels_r = [
            (g["sample_message"][:32] + "...") if len(g["sample_message"]) > 32 else g["sample_message"]
            for g in rev
        ]
        ax2.barh(y_pos, counts, color=bar_cols, height=0.6)
        ax2.set_yticks(y_pos)
        ax2.set_yticklabels(labels_r, fontsize=7.8, color=CHART_COLORS["INK"])
        for idx, count in enumerate(counts):
            ax2.text(count + max(counts) * 0.02, idx, str(count), va="center", fontsize=8, color=CHART_COLORS["MUTED"])
        ax2.set_xlim(0, max(counts) * 1.18)
        ax2.set_title("Top Repeated Fault Clusters", fontsize=10.5, fontweight="bold", color=CHART_COLORS["INK"], pad=10)
    else:
        ax2.text(
            0.5,
            0.5,
            "No repeated errors or warnings detected",
            ha="center",
            va="center",
            fontsize=9.5,
            color=CHART_COLORS["INFO"],
            transform=ax2.transAxes,
        )
        ax2.set_yticks([])
        ax2.set_xticks([])
        ax2.set_title("Top Repeated Fault Clusters", fontsize=10.5, fontweight="bold", color=CHART_COLORS["INK"], pad=10)

    ax2.grid(axis="x", color=CHART_COLORS["GRID"], linestyle="--", linewidth=0.7)
    ax2.set_axisbelow(True)
    for spine in ("top", "right"):
        ax2.spines[spine].set_visible(False)
    ax2.spines["left"].set_color(CHART_COLORS["GRID"])
    ax2.spines["bottom"].set_color(CHART_COLORS["GRID"])
    ax2.tick_params(axis="x", labelsize=8, colors=CHART_COLORS["MUTED"])

    plt.tight_layout(pad=1.6)
    fig.savefig(str(out_path), dpi=160)
    plt.close(fig)
    return filename


def generate_pdf_report(
    analysis: dict[str, Any],
    reports_folder: str | Path,
) -> Path:
    """Build a structured, editorial-styled incident PDF report via ReportLab."""
    dest_dir = ensure_directory(reports_folder)
    pdf_filename = f"LogTrace_Incident_Report_{analysis['id']}_{analysis['analysis_uid']}.pdf"
    out_path = resolve_safe_path(dest_dir, pdf_filename)

    chart_path = None
    if analysis.get("chart_filename"):
        candidate = resolve_safe_path(dest_dir, analysis["chart_filename"])
        if candidate.is_file():
            chart_path = candidate
    if chart_path is None:
        generated_chart = generate_incident_chart(analysis, dest_dir)
        if generated_chart:
            chart_path = resolve_safe_path(dest_dir, generated_chart)

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LTTitle",
        parent=styles["Heading1"],
        fontSize=19,
        textColor=colors.HexColor("#1C1917"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "LTSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#57534E"),
        spaceAfter=12,
    )
    section_style = ParagraphStyle(
        "LTSec",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#9A3412"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "LTBody",
        parent=styles["Normal"],
        fontSize=9.3,
        leading=13.5,
        textColor=colors.HexColor("#292524"),
        spaceAfter=6,
    )
    small_style = ParagraphStyle(
        "LTSmall",
        parent=styles["Normal"],
        fontSize=8.3,
        leading=11.5,
        textColor=colors.HexColor("#44403C"),
    )

    story: list[Any] = [
        Paragraph("LogTrace Incident Reconstruction Report", title_style),
        Paragraph(
            f"File: <b>{xml_escape(str(analysis['original_filename']))}</b> &nbsp;|&nbsp; "
            f"Severity: <b>{xml_escape(str(analysis['incident_severity']))}</b> &nbsp;|&nbsp; "
            f"Analysis ID: #{analysis['id']} ({xml_escape(str(analysis['analysis_uid']))})",
            subtitle_style,
        ),
        Paragraph("Executive Summary", section_style),
        Paragraph(
            xml_escape(analysis.get("summary_text") or "No summary generated."),
            body_style,
        ),
    ]

    # Metrics summary grid
    metrics_rows = [
        ["Metric", "Value", "Metric", "Value"],
        [
            "Total Non-Empty Lines",
            f"{analysis['total_lines']:,}",
            "CRITICAL Events",
            str(analysis["critical_count"]),
        ],
        [
            "Parsed / Unrecognized",
            f"{analysis['parsed_lines']:,} / {analysis['unrecognized_lines']:,}",
            "ERROR Events",
            str(analysis["error_count"]),
        ],
        [
            "File Size",
            format_bytes(analysis["file_size_bytes"]),
            "WARNING Events",
            str(analysis["warning_count"]),
        ],
        [
            "Window Duration",
            format_duration(analysis.get("duration_seconds")),
            "INFO / DEBUG",
            f"{analysis['info_count']} / {analysis['debug_count']}",
        ],
        [
            "First Timestamp",
            format_display_timestamp(analysis.get("first_timestamp")),
            "Last Timestamp",
            format_display_timestamp(analysis.get("last_timestamp")),
        ],
    ]
    metrics_table = Table(metrics_rows, colWidths=[1.75 * inch, 1.85 * inch, 1.65 * inch, 1.95 * inch])
    metrics_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1C1917")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#FAF8F4")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDD6CA")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([Spacer(1, 4), metrics_table])

    if chart_path and chart_path.is_file():
        story.append(Paragraph("Incident Timeline & Fault Distribution", section_style))
        story.append(RLImage(str(chart_path), width=7.1 * inch, height=2.6 * inch))

    # Root-cause clues
    clues = analysis.get("root_cause_clues") or []
    story.append(Paragraph("Possible Root-Cause Clues (Rule-Based Hypotheses)", section_style))
    if clues:
        for clue in clues[:5]:
            story.append(
                Paragraph(
                    f"<b>{xml_escape(str(clue['category']))}</b> [{xml_escape(str(clue['confidence']))} — {clue['evidence_count']} hits]: "
                    f"{xml_escape(str(clue['title']))}. {xml_escape(str(clue['explanation']))}",
                    body_style,
                )
            )
    else:
        story.append(Paragraph("No high-signal failure heuristics triggered for this file.", body_style))

    # Anomalies
    anomalies = analysis.get("anomalies") or []
    if anomalies:
        story.append(Paragraph("Detected Anomalies & Time Gaps", section_style))
        anom_rows = [["Type", "Severity", "Finding"]]
        for anom in anomalies[:8]:
            anom_rows.append(
                [
                    anom.get("type", "anomaly").replace("_", " ").title(),
                    anom.get("severity", "MEDIUM"),
                    Paragraph(
                        f"<b>{xml_escape(str(anom.get('title', '')))}</b>: {xml_escape(str(anom.get('description', '')))}",
                        small_style,
                    ),
                ]
            )
        anom_table = Table(anom_rows, colWidths=[1.35 * inch, 0.85 * inch, 5.0 * inch])
        anom_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1EDE6")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDD6CA")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(anom_table)

    # Top repeated fault clusters
    groups = [
        g for g in (analysis.get("event_groups") or []) if g.get("level") in ("CRITICAL", "ERROR", "WARNING")
    ][:10]
    if groups:
        story.append(Paragraph("Top Error & Warning Clusters", section_style))
        grp_rows = [["Level", "Count", "First Seen", "Sample Message"]]
        for g in groups:
            grp_rows.append(
                [
                    g["level"],
                    str(g["count"]),
                    format_display_timestamp(g.get("first_seen")),
                    Paragraph(xml_escape(g["sample_message"][:160]), small_style),
                ]
            )
        grp_table = Table(grp_rows, colWidths=[0.85 * inch, 0.65 * inch, 1.45 * inch, 4.25 * inch])
        grp_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1EDE6")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDD6CA")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(grp_table)

    # Reconstructed timeline milestones
    timeline = (analysis.get("timeline") or [])[:18]
    if timeline:
        story.append(Paragraph("Reconstructed Incident Timeline", section_style))
        tl_rows = [["Timestamp", "Phase", "Line(s)", "Details"]]
        for ev in timeline:
            line_lbl = (
                f"{ev['line_number']}-{ev['end_line']}"
                if ev.get("end_line") and ev["end_line"] != ev["line_number"]
                else str(ev.get("line_number", "—"))
            )
            tl_rows.append(
                [
                    format_display_timestamp(ev.get("timestamp")),
                    ev.get("phase", "Event"),
                    line_lbl,
                    Paragraph(
                        f"<b>{xml_escape(str(ev.get('title', '')))}</b> — {xml_escape(str(ev.get('message', '')[:140]))}",
                        small_style,
                    ),
                ]
            )
        tl_table = Table(tl_rows, colWidths=[1.35 * inch, 1.35 * inch, 0.7 * inch, 3.8 * inch])
        tl_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1EDE6")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.1),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDD6CA")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4.5),
                ]
            )
        )
        story.append(tl_table)

    doc.build(story)
    return out_path


def generate_csv_report(
    analysis: dict[str, Any],
    entries: list[dict[str, Any]],
    reports_folder: str | Path,
    export_type: str = "entries",
) -> Path:
    """Export parsed log entries or grouped error clusters to a safe CSV file."""
    dest_dir = ensure_directory(reports_folder)
    kind = "groups" if export_type == "groups" else "entries"
    csv_filename = f"LogTrace_{kind}_{analysis['id']}_{analysis['analysis_uid']}.csv"
    out_path = resolve_safe_path(dest_dir, csv_filename)

    buf = io.StringIO()
    writer = csv.writer(buf)

    if kind == "groups":
        writer.writerow(
            [
                "Level",
                "Count",
                "Repeated",
                "First Seen",
                "Last Seen",
                "Components",
                "Normalized Signature",
                "Sample Message",
            ]
        )
        for grp in analysis.get("event_groups") or []:
            writer.writerow(
                [
                    sanitize_csv_cell(grp.get("level")),
                    grp.get("count", 0),
                    "Yes" if grp.get("is_repeated") else "No",
                    sanitize_csv_cell(grp.get("first_seen") or ""),
                    sanitize_csv_cell(grp.get("last_seen") or ""),
                    sanitize_csv_cell(", ".join(grp.get("components") or [])),
                    sanitize_csv_cell(grp.get("signature")),
                    sanitize_csv_cell(grp.get("sample_message")),
                ]
            )
    else:
        writer.writerow(
            [
                "Line Number",
                "Timestamp ISO",
                "Raw Timestamp",
                "Level",
                "Component",
                "Recognized",
                "Message",
            ]
        )
        for entry in entries:
            writer.writerow(
                [
                    entry.get("line_number"),
                    sanitize_csv_cell(entry.get("timestamp_iso") or ""),
                    sanitize_csv_cell(entry.get("timestamp_raw") or ""),
                    sanitize_csv_cell(entry.get("level")),
                    sanitize_csv_cell(entry.get("component") or ""),
                    "Yes" if entry.get("is_recognized", True) else "No",
                    sanitize_csv_cell(entry.get("message")),
                ]
            )

    out_path.write_text(buf.getvalue(), encoding="utf-8-sig")
    return out_path
