"""Static renderers for the report model. They never look at evidence, only at model.Report.

All text is untrusted (it may come from a device or an APK). Both renderers first make it
visible (text with control, format or other non-printable characters, such as a newline or
a bidi override, is shown as its escaped ascii() form), then escape it for their format:
Markdown with backslash escapes, HTML with html.escape. The HTML is self-contained: inline
CSS, no scripts, no external resources, and a Content-Security-Policy that allows only that
one stylesheet (by hash) and nothing else.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re

from .model import Bullets, Fields, Notice, Para, Report, Section, Table

MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~&#!])")


def visible(text: str) -> str:
    return text if text.isprintable() else ascii(text)


# -- Markdown ---------------------------------------------------------------------

def md(text: str) -> str:
    """Inline text that cannot start markup: emphasis, code, links, raw HTML, entities, table
    cells or headings. Every value stays on its own line or cell (no newlines survive)."""
    return MD_SPECIAL.sub(r"\\\1", visible(text))


def _md_row(cells) -> str:
    return "| " + " | ".join(md(c) for c in cells) + " |"


def _md_block(b) -> list[str]:
    if isinstance(b, Para):
        return [md(b.text)]
    if isinstance(b, Notice):
        return [f"> **{md(b.text)}**"]
    if isinstance(b, Fields):
        return [f"- **{md(k)}:** {md(v)}" for k, v in b.rows]
    if isinstance(b, Bullets):
        return [f"- {md(i)}" for i in b.items]
    if isinstance(b, Table):
        return [_md_row(b.headers), "| " + " | ".join("---" for _ in b.headers) + " |",
                *(_md_row(r) for r in b.rows)]
    raise TypeError(f"unknown block {type(b).__name__}")


def markdown(report: Report) -> str:
    out = [f"# {md(report.title)}", ""]

    def section(s: Section, level: int) -> None:
        out.extend([f"{'#' * min(level, 6)} {md(s.title)}", ""])
        for b in s.blocks:
            out.extend(_md_block(b) + [""])
        for child in s.sections:
            section(child, level + 1)

    for s in report.sections:
        section(s, 2)
    return "\n".join(out).rstrip("\n") + "\n"


# -- HTML -------------------------------------------------------------------------

def h(text: str) -> str:
    return html.escape(visible(text), quote=True)


CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--head:#f6f8fa;--warn-bg:#fff8c5;
--warn-line:#d4a72c}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8d96a0;
--line:#30363d;--head:#161b22;--warn-bg:#3b2e00;--warn-line:#9e6a03}}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,
"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.6em}h2{margin-top:2em;border-bottom:1px solid var(--line);padding-bottom:.3em}
h3,h4,h5,h6{margin-top:1.5em}
.scroll{overflow-x:auto}
table{border-collapse:collapse;margin:.5em 0 1em;font-size:.92em}
th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top;
overflow-wrap:anywhere}
th{background:var(--head)}table.fields th{white-space:nowrap}
td{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.notice{background:var(--warn-bg);border-left:4px solid var(--warn-line);padding:8px 12px;
font-weight:600}
"""


def _html_block(b) -> str:
    if isinstance(b, Para):
        return f"<p>{h(b.text)}</p>"
    if isinstance(b, Notice):
        return f'<p class="notice">{h(b.text)}</p>'
    if isinstance(b, Fields):
        rows = "".join(f'<tr><th scope="row">{h(k)}</th><td>{h(v)}</td></tr>' for k, v in b.rows)
        return f'<div class="scroll"><table class="fields">{rows}</table></div>'
    if isinstance(b, Bullets):
        return "<ul>" + "".join(f"<li>{h(i)}</li>" for i in b.items) + "</ul>"
    if isinstance(b, Table):
        head = "".join(f'<th scope="col">{h(c)}</th>' for c in b.headers)
        body = "".join("<tr>" + "".join(f"<td>{h(c)}</td>" for c in r) + "</tr>" for r in b.rows)
        return (f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
                f"<tbody>{body}</tbody></table></div>")
    raise TypeError(f"unknown block {type(b).__name__}")


CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()


def to_html(report: Report) -> str:
    out = []

    def section(s: Section, level: int) -> None:
        tag = f"h{min(level, 6)}"
        out.append(f"<section><{tag}>{h(s.title)}</{tag}>")
        out.extend(_html_block(b) for b in s.blocks)
        for child in s.sections:
            section(child, level + 1)
        out.append("</section>")

    for s in report.sections:
        section(s, 2)
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
            f"style-src 'sha256-{CSS_HASH}'; base-uri 'none'; form-action 'none'\">\n"
            "<meta name=\"referrer\" content=\"no-referrer\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            f"<title>{h(report.title)}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n"
            f"<h1>{h(report.title)}</h1>\n" + "\n".join(out) + "\n</main>\n</body>\n</html>\n")


RENDERERS = {"markdown": markdown, "html": to_html}
SUFFIXES = {"markdown": ".md", "html": ".html"}
