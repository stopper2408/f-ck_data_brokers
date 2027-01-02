"""Optional, local-only web UI for one person on 127.0.0.1.

Zero third-party dependencies, single-threaded HTTPServer on an ephemeral port,
one-time bootstrap URL token exchanged for an HttpOnly SameSite=Strict session
cookie, strict CSP with zero 'unsafe-inline', and zero mail credentials over
HTTP (SMTP, IMAP, OAuth, alias_domain, and own_domain stay CLI-only).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import http.cookies
import os
import re
import secrets
import signal
import socket
import time
import urllib.parse
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, TypeVar

from . import (
    clock,
    commands,
    coverage,
    errors,
    formcheck,
    kinds,
    laws,
    pages,
    person,
    records,
    regions,
    replies,
    roster,
    storage,
    telecom,
    templates,
    tracker,
)
from .shapes import State


MAX_BODY_BYTES = 512 * 1024
SOCKET_TIMEOUT = 15
IDLE_TIMEOUT = 1800.0
MAX_FLASH_ITEMS = 64
COOKIE_NAME = 'fdb_session'
CSP = (
    "default-src 'none'; style-src 'self'; script-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
URL_RE = re.compile(r'https?://[^\s<>"\')]+')
SAFE_FLASH_ID = re.compile(r'[A-Za-z0-9_-]{8,64}')
T = TypeVar('T')
UndoAction = tuple[str, dict[str, str], str]
Flash = tuple[str, str, UndoAction | None]

STYLE_CSS = """
:root { color-scheme: light; --paper: #f7f5f0; --sheet: #fff; --ink: #151514; --muted: #57534e; --line: #d6d1c6; --subtle: #eeebe3; --rust: #9a3412; --forest: #166534; --ochre: #854d0e; --focus: #1d4ed8; --bw: 1px; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) { color-scheme: dark; --paper: #161614; --sheet: #1f1e1b; --ink: #ebe8e0; --muted: #a8a29e; --line: #35332d; --subtle: #262521; --rust: #ea8a64; --forest: #74c69d; --ochre: #e9c46a; --focus: #93c5fd; }
}
:root[data-theme="dark"] { color-scheme: dark; --paper: #161614; --sheet: #1f1e1b; --ink: #ebe8e0; --muted: #a8a29e; --line: #35332d; --subtle: #262521; --rust: #ea8a64; --forest: #74c69d; --ochre: #e9c46a; --focus: #93c5fd; }
:root[data-contrast="high"] { color-scheme: light; --paper: #fff; --sheet: #fff; --ink: #000; --muted: #1f1f1f; --line: #000; --subtle: #e5e5e5; --rust: #7a0000; --forest: #004d26; --ochre: #663d00; --focus: #003c86; --bw: 2px; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"])[data-contrast="high"] { color-scheme: dark; --paper: #000; --sheet: #000; --ink: #fff; --muted: #e5e5e5; --line: #fff; --subtle: #222; --rust: #ff9c8a; --forest: #80f0b5; --ochre: #ffe066; --focus: #ffe600; --bw: 2px; }
}
:root[data-theme="dark"][data-contrast="high"] { color-scheme: dark; --paper: #000; --sheet: #000; --ink: #fff; --muted: #e5e5e5; --line: #fff; --subtle: #222; --rust: #ff9c8a; --forest: #80f0b5; --ochre: #ffe066; --focus: #ffe600; --bw: 2px; }
* { box-sizing: border-box; }
html { scrollbar-gutter: stable; background: var(--paper); color: var(--ink); font: 16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
body { margin: 0; }
a { color: var(--ink); text-decoration: underline; text-underline-offset: 2px; text-decoration-color: var(--muted); }
a:hover { text-decoration-color: var(--ink); }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }
.num { font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }
.small { font-size: 0.875rem; }
.wrap { max-width: 58rem; margin: 0 auto; padding: 0 1.25rem; }
.wrap.wide { max-width: 76rem; }
header.top { border-bottom: 1px solid var(--line); background: var(--paper); }
.top-inner { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.5rem 1.4rem; padding: 0.9rem 0 0; }
.brand { font-weight: 700; letter-spacing: -0.02em; text-decoration: none; padding-bottom: 0.65rem; white-space: nowrap; }
nav.main { display: flex; flex-wrap: wrap; gap: 0.25rem 1.1rem; flex: 1; align-items: baseline; }
nav.main a { text-decoration: none; color: var(--muted); padding: 0 0 0.65rem; border-bottom: 2px solid transparent; font-size: 0.95rem; white-space: nowrap; }
nav.main a:hover { color: var(--ink); }
nav.main a.active { color: var(--ink); font-weight: 600; border-bottom-color: var(--ink); }
nav.main a.end { margin-left: auto; }
.header-controls { display: flex; gap: 0.4rem; align-items: center; padding-bottom: 0.45rem; }
.theme-toggle { font: inherit; font-size: 0.82rem; color: var(--muted); background: transparent; border: var(--bw) solid var(--line); border-radius: 2px; min-height: 2.25rem; padding: 0.25rem 0.6rem; cursor: pointer; white-space: nowrap; }
.theme-toggle:hover { color: var(--ink); border-color: var(--ink); }
.tip { cursor: help; text-decoration: underline dotted var(--muted); text-underline-offset: 2px; }
main { padding: 1.75rem 0 3rem; }
h1 { font-size: 1.65rem; line-height: 1.2; letter-spacing: -0.02em; margin: 0 0 0.45rem; }
h2 { font-size: 1.15rem; margin: 1.6rem 0 0.55rem; }
h3 { font-size: 1rem; margin: 1rem 0 0.35rem; }
p { margin: 0 0 0.8rem; max-width: 68ch; }
.lead { color: var(--muted); margin-bottom: 1.3rem; }
hr { border: 0; border-top: var(--bw) solid var(--line); margin: 1.6rem 0; }
.notice { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.6rem 1rem; border: var(--bw) solid var(--line); border-left: 4px solid var(--ink); background: var(--sheet); padding: 0.75rem 1rem; margin: 0 0 1.2rem; }
.notice-body { flex: 1; min-width: 14rem; }
.notice p { margin: 0; max-width: none; }
.notice p + p { margin-top: 0.35rem; }
.notice-err { border-left-color: var(--rust); }
.notice-ok { border-left-color: var(--forest); }
.notice-warn { border-left-color: var(--ochre); }
.privacy-box { border: var(--bw) solid var(--line); background: var(--sheet); padding: 0.75rem 1rem; margin: 1rem 0 1.25rem; max-width: 44rem; }
.privacy-box p { margin: 0; font-size: 0.9rem; }
.privacy-box p + p { margin-top: 0.3rem; }
.btn { display: inline-flex; align-items: center; justify-content: center; font: inherit; font-size: 0.9rem; font-weight: 500; min-height: 2.5rem; padding: 0.4rem 0.9rem; border: var(--bw) solid var(--ink); background: var(--sheet); color: var(--ink); text-decoration: none; cursor: pointer; border-radius: 2px; vertical-align: middle; line-height: 1.2; white-space: nowrap; }
.btn:hover { background: var(--subtle); }
.btn-primary { background: var(--ink); color: var(--paper); border-color: var(--ink); }
.btn-primary:hover { opacity: 0.88; background: var(--ink); }
.btn-danger { border-color: var(--rust); color: var(--rust); }
.btn-quiet { border: 0; background: transparent; padding: 0; color: var(--muted); text-decoration: underline; text-underline-offset: 2px; font-size: 0.875rem; cursor: pointer; }
.btn-quiet:hover { color: var(--ink); }
.actions { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin: 0.65rem 0; }
form.inline { display: inline; margin: 0; }
.progress-strip { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: var(--bw) solid var(--line); background: var(--sheet); margin: 0 0 1.25rem; }
.progress-strip a { display: block; padding: 0.8rem 1rem; text-decoration: none; border-right: var(--bw) solid var(--line); color: var(--ink); }
.progress-strip a:last-child { border-right: 0; }
.progress-strip a:hover { background: var(--subtle); }
.progress-num { display: block; font-size: 1.5rem; font-weight: 700; line-height: 1.2; font-variant-numeric: tabular-nums; }
.progress-lbl { display: block; font-size: 0.82rem; color: var(--muted); margin-top: 0.15rem; }
.queue-list { list-style: none; padding: 0; margin: 0 0 1.25rem; border-top: var(--bw) solid var(--line); }
.queue-list li { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.6rem 1rem; padding: 0.85rem 0; border-bottom: var(--bw) solid var(--line); }
.queue-meta { flex: 1; min-width: 16rem; }
.queue-title { font-weight: 600; display: block; }
.item { border-top: var(--bw) solid var(--line); padding: 1.2rem 0 1.2rem 0.9rem; border-left: 3px solid var(--line); }
.item:last-of-type { border-bottom: var(--bw) solid var(--line); }
.stage-draft { border-left-color: var(--ochre) !important; }
.stage-wait { border-left-color: var(--muted) !important; }
.stage-bad { border-left-color: var(--rust) !important; }
.stage-done { border-left-color: var(--forest) !important; }
.item-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.35rem 0.75rem; margin-bottom: 0.4rem; }
.item-head h2 { margin: 0; }
.history-line { font-size: 0.82rem; color: var(--muted); margin: 0.35rem 0 0; font-variant-numeric: tabular-nums; }
.stage-tabs { display: flex; flex-wrap: wrap; gap: 0.25rem 0.95rem; margin: 0 0 0.75rem; font-size: 0.9rem; font-variant-numeric: tabular-nums; }
.stage-tabs a { text-decoration: none; color: var(--muted); padding-bottom: 0.25rem; border-bottom: 2px solid transparent; white-space: nowrap; }
.stage-tabs a:hover { color: var(--ink); }
.stage-tabs a.active { color: var(--ink); font-weight: 600; border-bottom-color: var(--ink); }
.tag { font-size: 0.8rem; color: var(--muted); border: var(--bw) solid var(--line); padding: 0.08rem 0.4rem; border-radius: 2px; }
.tag-warn { color: var(--rust); border-color: var(--rust); }
.tag-wait { color: var(--ochre); border-color: var(--ochre); }
pre.letter { background: var(--sheet); border: var(--bw) solid var(--line); padding: 1rem 1.15rem; max-width: 68ch; white-space: pre-wrap; overflow-wrap: break-word; font: 0.92rem/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0.65rem 0 0.45rem; }
.field { margin: 0 0 0.85rem; max-width: 34rem; }
.field.wide { max-width: 48rem; }
.field label { display: block; font-weight: 600; font-size: 0.9rem; margin-bottom: 0.25rem; }
.field input[type="text"], .field input[type="email"], .field input[type="url"], .field input[type="number"], .field input[type="search"], .field select, .field textarea {
  width: 100%; min-height: 2.5rem; font: inherit; font-size: 0.95rem; padding: 0.45rem 0.6rem; border: var(--bw) solid var(--line); background: var(--sheet); color: var(--ink); border-radius: 2px;
}
.field textarea { min-height: 11rem; line-height: 1.45; resize: vertical; }
.field .hint { display: block; font-size: 0.82rem; color: var(--muted); margin-top: 0.2rem; }
.field-check { display: flex; align-items: flex-start; gap: 0.5rem; max-width: 42rem; margin: 0 0 0.85rem; }
.field-check input { margin-top: 0.28rem; }
.field-row { display: flex; flex-wrap: wrap; gap: 0.75rem 1rem; align-items: flex-end; margin-bottom: 0.75rem; }
.field-row .field { margin: 0; min-width: 9rem; flex: 1; max-width: 18rem; }
.field-row .field.narrow { flex: 0 0 6rem; min-width: 6rem; }
.toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.65rem 1rem; padding: 0.75rem 0; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); margin: 0 0 1rem; }
.toolbar form.inline { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }
.toolbar input[type="search"] { min-height: 2.5rem; font: inherit; font-size: 0.9rem; line-height: 1.35; padding: 0.4rem 0.65rem; border: var(--bw) solid var(--line); background: var(--sheet); color: var(--ink); border-radius: 2px; width: 16rem; max-width: 100%; }
.toolbar input[type="search"]::placeholder { color: var(--muted); }
.toolbar + .table-wrap { margin-top: -1rem; border-top: 0; }
.summary-line { font-size: 0.9rem; color: var(--muted); margin: 0 0 1rem; font-variant-numeric: tabular-nums; }
details { border-top: 1px solid var(--line); padding: 0.8rem 0; }
details:last-of-type { border-bottom: 1px solid var(--line); }
details > summary { cursor: pointer; font-weight: 600; list-style-position: inside; }
details[open] > summary { margin-bottom: 0.75rem; }
details.inline-edit { border: 0; padding: 0; display: inline; }
details.inline-edit > summary { font-weight: 400; font-size: 0.82rem; color: var(--muted); text-decoration: underline; list-style: none; display: inline; }
details.inline-edit > summary::-webkit-details-marker { display: none; }
details.inline-edit[open] > summary { margin: 0; }
details.inline-edit form { margin-top: 0.35rem; display: flex; gap: 0.35rem; flex-wrap: wrap; align-items: center; }
details.inline-edit input[type="text"] { width: 10rem; padding: 0.2rem 0.4rem; border: 1px solid var(--line); background: var(--sheet); color: var(--ink); font: inherit; font-size: 0.85rem; }
.table-wrap { overflow-x: auto; border-top: 1px solid var(--line); }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 0.55rem 0.65rem 0.55rem 0; border-bottom: 1px solid var(--line); }
th { font-weight: 600; position: sticky; top: 0; background: var(--paper); white-space: nowrap; }
td.num, th.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
td.lead-cell { border-left: 3px solid var(--line); padding-left: 0.6rem; }
.st-done { color: var(--forest); }
.st-bad { color: var(--rust); }
.st-wait { color: var(--ochre); }
.log-list { margin: 0.35rem 0 0; padding-left: 1.1rem; font-size: 0.82rem; color: var(--muted); }
ul.plain { margin: 0.4rem 0 1rem; padding-left: 1.25rem; }
ul.plain li { margin-bottom: 0.4rem; max-width: 68ch; }
.pages { display: flex; gap: 1rem; align-items: center; margin-top: 1rem; font-size: 0.9rem; }
.copy-fallback { position: fixed; top: 0; opacity: 0; }
footer.site { border-top: 1px solid var(--line); padding: 1rem 0 2rem; color: var(--muted); font-size: 0.875rem; }
.foot-inner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.5rem 1rem; }
@media (max-width: 640px) { nav.main a.end { margin-left: 0; } .progress-strip { grid-template-columns: 1fr; } .progress-strip a { border-right: 0; border-bottom: var(--bw) solid var(--line); } .progress-strip a:last-child { border-bottom: 0; } .field-row { flex-direction: column; align-items: stretch; } .field-row .field, .field-row .field.narrow { max-width: none; } }
""".lstrip()

APP_JS = """
'use strict';
(function () {
  try {
    var t = window.localStorage.getItem('fdb-theme');
    if (t === 'light' || t === 'dark') { document.documentElement.setAttribute('data-theme', t); }
    if (window.localStorage.getItem('fdb-contrast') === 'high') { document.documentElement.setAttribute('data-contrast', 'high'); }
  } catch (err) {}
})();
function activeTheme() {
  var chosen = document.documentElement.getAttribute('data-theme');
  if (chosen === 'light' || chosen === 'dark') { return chosen; }
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}
function syncPrefs() {
  var tb = document.getElementById('theme-toggle');
  if (tb) {
    var dark = activeTheme() === 'dark';
    tb.textContent = dark ? 'Light mode' : 'Dark mode';
    tb.setAttribute('aria-pressed', dark ? 'true' : 'false');
  }
  var cb = document.getElementById('contrast-toggle');
  if (cb) {
    var high = document.documentElement.getAttribute('data-contrast') === 'high';
    cb.textContent = high ? 'Normal contrast' : 'High contrast';
    cb.setAttribute('aria-pressed', high ? 'true' : 'false');
  }
}
if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', syncPrefs); } else { syncPrefs(); }
document.addEventListener('keydown', function (e) {
  var tag = e.target && e.target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') { return; }
  if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    var box = document.getElementById('ledger-filter') || document.getElementById('bq');
    if (box) { e.preventDefault(); box.focus(); }
    return;
  }
  if (e.altKey && !e.ctrlKey && !e.metaKey && e.key >= '1' && e.key <= '6') {
    var links = document.querySelectorAll('nav.main a');
    var target = links[Number(e.key) - 1];
    if (target) { e.preventDefault(); window.location.href = target.href; }
  }
});
document.addEventListener('click', function (e) {
  var t = e.target;
  if (!t || !t.closest) { return; }
  if (t.closest('#theme-toggle')) {
    var next = activeTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { window.localStorage.setItem('fdb-theme', next); } catch (err) {}
    syncPrefs();
    return;
  }
  if (t.closest('#contrast-toggle')) {
    var high = document.documentElement.getAttribute('data-contrast') === 'high';
    if (high) {
      document.documentElement.removeAttribute('data-contrast');
      try { window.localStorage.removeItem('fdb-contrast'); } catch (err) {}
    } else {
      document.documentElement.setAttribute('data-contrast', 'high');
      try { window.localStorage.setItem('fdb-contrast', 'high'); } catch (err) {}
    }
    syncPrefs();
    return;
  }
  var copyBtn = t.closest('[data-copy]');
  if (!copyBtn) { return; }
  var val = copyBtn.getAttribute('data-copy');
  var orig = copyBtn.getAttribute('data-label') || copyBtn.textContent;
  copyBtn.setAttribute('data-label', orig);
  function mark(msg) { copyBtn.textContent = msg; window.setTimeout(function () { copyBtn.textContent = orig; }, 1600); }
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = val; ta.setAttribute('readonly', ''); ta.className = 'copy-fallback';
    document.body.appendChild(ta); ta.select();
    var ok = false; try { ok = document.execCommand('copy'); } catch (err) {}
    document.body.removeChild(ta);
    mark(ok ? 'Copied' : 'Select text below');
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(val).then(function () { mark('Copied'); }, fallback);
  } else { fallback(); }
});
document.addEventListener('input', function (e) {
  if (!e.target || e.target.id !== 'ledger-filter') { return; }
  var q = e.target.value.toLowerCase();
  document.querySelectorAll('#ledger-body tr').forEach(function (row) {
    row.hidden = q && row.textContent.toLowerCase().indexOf(q) < 0;
  });
});
""".lstrip()

ASSET_VERSION = hashlib.sha256((STYLE_CSS + APP_JS).encode('utf-8')).hexdigest()[:8]


# ---------------------------------------------------------------------------
# Security & HTML helpers
# ---------------------------------------------------------------------------

def esc(value: object) -> str:
    return html.escape('' if value is None else str(value), quote=True)


def safe_url(value: object) -> str:
    """Allow only http://, https://, and mailto: URLs without control characters."""
    raw = str(value or '').strip()
    if not raw or '\\' in raw or re.search(r'[\x00-\x1f\x7f]', raw):
        return ''
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ''
    scheme = parsed.scheme.lower()
    if scheme in ('http', 'https'):
        return raw if parsed.netloc else ''
    if scheme == 'mailto':
        return raw if parsed.path else ''
    return ''


def linkify(text: str) -> str:
    parts: list[str] = []
    pos = 0
    for match in URL_RE.finditer(text):
        parts.append(esc(text[pos:match.start()]))
        raw = match.group(0).rstrip('.,;:)')
        href = safe_url(raw)
        parts.append('<a href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + esc(raw) + '</a>' if href else esc(raw))
        parts.append(esc(match.group(0)[len(raw):]))
        pos = match.end()
    parts.append(esc(text[pos:]))
    return ''.join(parts)


def valid_host(host_header: str | None, port: int) -> bool:
    return bool(host_header) and host_header.strip().lower() in ('127.0.0.1:' + str(port), 'localhost:' + str(port))


def valid_origin(headers: Any, port: int) -> bool:
    fetch_site = (headers.get('Sec-Fetch-Site') or '').strip().lower()
    if fetch_site and fetch_site not in ('same-origin', 'none'):
        return False
    origin = (headers.get('Origin') or '').strip().lower()
    return (not origin) or origin in ('http://127.0.0.1:' + str(port), 'http://localhost:' + str(port))


def parse_limit(value: str, default: int, maximum: int = 500) -> int:
    try:
        number = int(str(value or default).strip())
    except ValueError:
        return default
    return max(0, min(maximum, number))


def csrf_field(token: str) -> str:
    return '<input type="hidden" name="csrf" value="' + esc(token) + '">'


def copy_btn(value: str, label: str, tip: str = '') -> str:
    return '<button type="button" class="btn" data-copy="' + esc(value) + '"' + (' title="' + esc(tip) + '"' if tip else '') + '>' + esc(label) + '</button>'


def ext_link(url: str, label: str, primary: bool = False, tip: str = '') -> str:
    href = safe_url(url)
    if not href:
        return ''
    target = '' if href.lower().startswith('mailto:') else ' target="_blank" rel="noopener noreferrer"'
    return '<a class="btn' + (' btn-primary' if primary else '') + '" href="' + esc(href) + '"' + target + (' title="' + esc(tip) + '"' if tip else '') + '>' + esc(label) + '</a>'


def post_button(action: str, token: str, label: str, fields: dict[str, str] | None = None, cls: str = 'btn', tip: str = '') -> str:
    hidden = csrf_field(token) + ''.join('<input type="hidden" name="' + esc(k) + '" value="' + esc(v) + '">' for k, v in (fields or {}).items())
    return '<form class="inline" method="post" action="' + esc(action) + '">' + hidden + '<button type="submit" class="' + esc(cls) + '"' + (' title="' + esc(tip) + '"' if tip else '') + '>' + esc(label) + '</button></form>'


def state_class(words: str) -> str:
    if any(t in words for t in ('deleted', 'hold nothing', 'they say opted out')):
        return 'st-done'
    if any(t in words for t in ('refused', 'dead', 'demands ID', 'on hold')):
        return 'st-bad'
    return 'st-wait' if any(t in words for t in ('waiting', 'not sent', 'not submitted', 'received', 'opted out')) else ''


def waiting_label(request: dict[str, Any], now: int) -> str:
    sent_at = request.get('sent_at') or 0
    if not sent_at:
        return '—'
    days = max(0, (now - int(sent_at)) // clock.DAY)
    if tracker.waiting_for_reply(request) and request.get('due_at') and request['due_at'] < now:
        return str(days) + 'd (' + str(max(1, (now - int(request['due_at'])) // clock.DAY)) + 'd overdue)'
    return str(days) + 'd'


def mutate(action: Callable[[State], T], keep_current: bool = True) -> T:
    with storage.one_at_a_time():
        state = storage.load()
        if keep_current:
            roster.keep_current(state)
        result = action(state)
        storage.save(state)
        return result


def request_stage(req: dict[str, Any], now: int) -> str:
    if req['state'] in ('done', 'no_record') or (req['state'] == 'suppressed' and tracker.opt_out_settles(req)):
        return 'closed'
    if req['state'] in ('refused', 'bounced', 'id_wall', 'form_blocked'):
        return 'attention'
    if tracker.waiting_for_reply(req) and req.get('due_at') and req['due_at'] < now:
        return 'overdue'
    return 'waiting' if tracker.waiting_for_reply(req) else 'draft'


def stage_css(stage: str) -> str:
    return {'closed': 'stage-done', 'attention': 'stage-bad', 'overdue': 'stage-bad', 'waiting': 'stage-wait'}.get(stage, 'stage-draft')


def stage_counts(state: State, now: int) -> dict[str, int]:
    counts = {'all': 0, 'draft': 0, 'waiting': 0, 'overdue': 0, 'attention': 0, 'closed': 0}
    for req in state['requests'].values():
        counts['all'] += 1
        counts[request_stage(req, now)] += 1
    return counts


def history_line(req: dict[str, Any]) -> str:
    logs = (req.get('log') or [])[-2:]
    return '<div class="history-line">History: ' + esc(' · '.join(logs)) + '</div>' if logs else ''


def render_page(title: str, body: str, state: State, token: str, active: str, flash: Flash | None = None, wide: bool = False) -> str:
    has_profile = bool(state.get('profile'))
    letters_n = len(records.unsent(state)) if has_profile else 0
    forms_n = len(records.forms_waiting(state)) if has_profile else 0
    nav = [
        ('/', 'Queue', 'queue', '', 'What needs attention right now (Alt+1)'),
        ('/letters', 'Letters (' + str(letters_n) + ')' if letters_n else 'Letters', 'letters', '', 'Review and send drafted deletion emails (Alt+2)'),
        ('/forms', 'Forms (' + str(forms_n) + ')' if forms_n else 'Forms', 'forms', '', 'Brokers that require their own web form (Alt+3)'),
        ('/replies', 'Replies', 'replies', '', 'Paste broker replies and draft answers (Alt+4)'),
        ('/ledger', 'Ledger', 'ledger', '', 'Full status table of every request (Alt+5)'),
        ('/setup', 'Details', 'setup', ' end', 'Your profile details and broker preferences (Alt+6)'),
    ]
    nav_html = ''.join('<a href="' + h + '" class="' + ('active' if k == active else '') + x + '" title="' + esc(t) + '">' + esc(lbl) + '</a>' for h, lbl, k, x, t in nav)
    notice = ''
    if flash:
        kind, msg, undo = flash
        cls = {'err': 'notice-err', 'ok': 'notice-ok', 'warn': 'notice-warn'}.get(kind, '')
        undo_html = post_button(undo[0], token, undo[2], undo[1], tip='Revert the last action') if undo else ''
        notice = '<div class="notice ' + cls + '" role="' + ('alert' if kind == 'err' else 'status') + '"><div class="notice-body">' + ''.join('<p>' + linkify(line) + '</p>' for line in msg.split('\n') if line.strip()) + '</div>' + undo_html + '</div>'
    try:
        data_dir = str(storage.home())
    except errors.Oops:
        data_dir = '~/.fuck_data_brokers'
    wrap = 'wrap wide' if wide else 'wrap'
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>' + esc(title) + ' — f*ck_data_brokers</title>'
        '<link rel="stylesheet" href="/style.css?v=' + ASSET_VERSION + '">'
        '<script src="/app.js?v=' + ASSET_VERSION + '"></script></head><body>'
        '<header class="top"><div class="wrap top-inner">'
        '<a class="brand" href="/" title="Go to next actions queue">f*ck_data_brokers</a>'
        '<nav class="main" aria-label="Main">' + nav_html + '</nav>'
        '<div class="header-controls">'
        '<button type="button" id="contrast-toggle" class="theme-toggle" title="Switch between normal and high-contrast colors">High contrast</button>'
        '<button type="button" id="theme-toggle" class="theme-toggle" title="Switch between light and dark theme">Theme</button>'
        '</div></div></header><main><div class="' + wrap + '">' + notice + body + '</div></main>'
        '<footer class="site"><div class="' + wrap + ' foot-inner">'
        '<span>Local only (<span class="mono">127.0.0.1</span>) · Records in <span class="mono">' + esc(data_dir) + '</span> · Shortcuts: <code>/</code> filter, <code>Alt+1–6</code> tabs.</span>'
        + post_button('/quit', token, 'Stop server', cls='btn-quiet', tip='Shut down this local web server cleanly') +
        '</div></footer></body></html>'
    )


# ---------------------------------------------------------------------------
# Workflow views
# ---------------------------------------------------------------------------

def render_setup(state: State, token: str, flash: Flash | None) -> str:
    profile = state.get('profile') or {}
    place = profile.get('place') or 'other'
    country = profile.get('country') or ''
    options = ''.join(
        '<option value="' + esc(k) + '"' + (' selected' if k == place else '') + '>'
        + esc(lbl + (' (privacy policy)' if laws.applicable(law) == 'policy' and k != 'other' else '')) + '</option>'
        for k, (lbl, law) in laws.PLACES.items()
    )
    german = ''
    if state.get('profile') and person.law_of(state) in templates.GERMAN_LAWS:
        german = (
            '<div class="field-check"><input id="german" type="checkbox" name="german" value="1"'
            + (' checked' if profile.get('language') == 'de' else '') + '>'
            '<label for="german">Write first letters to German-speaking brokers in German '
            '<span class="muted small">(most German replies stay unclear for you to read)</span></label></div>'
        )
    domains_note = ''
    if profile.get('alias_domain') or profile.get('own_domain'):
        shown = ', '.join(v for v in (profile.get('alias_domain'), profile.get('own_domain')) if v)
        domains_note = '<p class="small muted">Saved domain settings (CLI-only to change): <span class="mono">' + esc(shown) + '</span></p>'
    tips = ('<p class="small muted">' + linkify(person.DROP_TIP if place == 'california' else regions.TIP) + '</p>') if (place == 'california' or place in regions.PLACES) else ''
    intro = 'Enter the minimum details needed for legal deletion requests. No street address, no birthday, no ID.' if not state.get('profile') else 'Saved on this computer. Updating your details rewrites any letter or form sheet not sent yet.'
    privacy_box = ''
    if state.get('profile'):
        sent_parts = [profile['name'], ', '.join(person.lookup_emails(profile))] + [profile[k] for k in ('city', 'region', 'country') if profile.get(k)]
        privacy_box = '<div class="privacy-box"><p><strong>What leaves your computer when you send a letter:</strong> ' + esc(' · '.join(p for p in sent_parts if p)) + '.</p><p class="muted">Never sent: street address, date of birth, or ID documents. All records stay on this machine.</p></div>'
    body = (
        '<h1>Your details</h1><p class="lead">' + esc(intro) + '</p>' + privacy_box +
        '<form method="post" action="/setup">' + csrf_field(token) +
        '<div class="field"><label for="name">Full legal name</label><input id="name" type="text" name="name" required value="' + esc(profile.get('name', '')) + '"></div>'
        '<div class="field"><label for="email">Email address</label><input id="email" type="email" name="email" required value="' + esc(profile.get('email', '')) + '"><span class="hint">Brokers reply here. Letters are sent from it.</span></div>'
        '<div class="field"><label for="place">Jurisdiction</label><select id="place" name="place">' + options + '</select><span class="hint">Decides which law your letters quote and which regulator takes complaints.</span></div>'
        '<details><summary>Optional details (other emails, location)</summary>'
        '<div class="field"><label for="email2">Other emails brokers may have</label><input id="email2" type="text" name="email2" value="' + esc(profile.get('email2', '')) + '"><span class="hint">Comma-separated. Leave blank if none.</span></div>'
        '<div class="field-check"><input id="reply_only" type="checkbox" name="reply_only" value="1"' + (' checked' if profile.get('reply_only') else '') + '>'
        '<label for="reply_only" class="tip" title="Keeps a dedicated privacy mailbox out of the broker lookup list">First address is reply-only. Letters give brokers only the other emails above to look you up.</label></div>'
        '<div class="field"><label for="country">Country or territory</label><input id="country" type="text" name="country" value="' + esc(country) + '"></div>'
        '<div class="field"><label for="city">City, town, or village</label><input id="city" type="text" name="city" value="' + esc(profile.get('city', '')) + '"></div>'
        '<div class="field"><label for="region">' + esc(commands.region_prompt(country)) + '</label><input id="region" type="text" name="region" value="' + esc(profile.get('region', '')) + '"></div>'
        + german + '<p class="small muted">To set or change a catch-all alias domain or private domain, run <code>python fuck_data_brokers.py setup</code> in a terminal.</p>'
        '</details>' + domains_note +
        '<div class="actions"><button type="submit" class="btn btn-primary" title="Save your details and rewrite any unsent drafts">Save details</button></div></form>' + tips
    )
    if state.get('profile'):
        body += (
            '<hr><h2>Who gets letters</h2><form method="post" action="/settings">' + csrf_field(token) +
            '<div class="field-check"><input id="business" type="checkbox" name="business" value="1"' + (' checked' if state.get('business') else '') + '>'
            '<label for="business" class="tip" title="Companies that sell work emails, job titles, and office numbers to sales teams">Include sellers of work contacts. <span class="muted small">Off by default. Turning it off drops unsent drafts to them.</span></label></div>'
            '<div class="field-check"><input id="registered" type="checkbox" name="registered" value="1"' + (' checked' if state.get('registered') else '') + '>'
            '<label for="registered" class="tip" title="Limits letters to companies listed on a public state data broker registry">Write only to brokers on a government registry. <span class="muted small">Turning it on drops unsent drafts to unregistered brokers.</span></label></div>'
            '<div class="field-check"><input id="avoid_apps" type="checkbox" name="avoid_apps" value="1"' + (' checked' if roster.apps_avoided(state) else '') + '>'
            '<label for="avoid_apps" class="tip" title="Prevents drafting requests to consumer platforms where you may hold an account">Exclude app platforms (<span class="mono">app-*</span>) completely. <span class="muted small">Requests already sent carry on.</span></label></div>'
            '<div class="actions"><button type="submit" class="btn" title="Apply these broker filtering choices">Save choices</button></div></form>'
        )
    return render_page('Details', body, state, token, 'setup', flash)


def render_broker_tools(state: State, token: str, query: dict[str, list[str]]) -> str:
    q = (query.get('q') or [''])[0].strip()
    kind = (query.get('kind') or [''])[0].strip()
    way = (query.get('way') or [''])[0].strip()
    searched = bool(q or kind or way)
    results_html = ''
    if searched:
        try:
            found = roster.find_brokers(state, q, limit=50, kind=kind, way=way)
        except errors.Oops as problem:
            results_html = '<p class="st-bad">' + esc(problem) + '</p>'
        else:
            rows = []
            for item in found['brokers']:
                skipped = item['status'] == 'skipped by you'
                btn = post_button('/brokers/skip', token, 'Unskip' if skipped else 'Skip', {'text': item['name'], 'undo': '1' if skipped else '0'}, tip='Allow writing to this broker again' if skipped else 'Never write to this broker and drop any unsent draft')
                rows.append('<tr><td><strong>' + esc(item['name']) + '</strong><br><span class="small muted mono">' + esc(item['email'] or item['website'] or '') + '</span></td><td class="small">' + esc(item['type']) + '</td><td class="small">' + esc(item['status']) + '</td><td>' + btn + '</td></tr>')
            results_html = ('<p class="small muted num">' + str(found['matching']) + ' match' + ('es' if found['matching'] != 1 else '') + (' (first 50).' if found['matching'] > 50 else '.') + '</p><div class="table-wrap"><table><thead><tr><th>Broker</th><th>Type</th><th>Status</th><th></th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>') if rows else '<p class="small muted">No matching brokers.</p>'
    type_opts = '<option value="">All types</option>' + ''.join('<option value="' + esc(k) + '"' + (' selected' if k == kind else '') + '>' + esc(k) + '</option>' for k in kinds.TYPES)
    way_opts = '<option value="">Any opt-out</option>' + ''.join('<option value="' + esc(k) + '"' + (' selected' if k == way else '') + '>' + esc(k) + '</option>' for k in kinds.OPTOUTS)
    return (
        '<details' + (' open' if searched else '') + '><summary>Find, skip, or add a broker</summary>'
        '<form method="get" action="/"><div class="field-row">'
        '<div class="field"><label for="bq">Name contains</label><input id="bq" type="search" name="q" value="' + esc(q) + '"></div>'
        '<div class="field"><label for="bk">Type</label><select id="bk" name="kind">' + type_opts + '</select></div>'
        '<div class="field"><label for="bw">Opt-out</label><select id="bw" name="way">' + way_opts + '</select></div>'
        '<button type="submit" class="btn">Search</button></div></form>' + results_html +
        '<h3>Add one broker by hand</h3><form method="post" action="/brokers/add">' + csrf_field(token) +
        '<div class="field-row">'
        '<div class="field"><label for="aname">Name</label><input id="aname" type="text" name="name" required></div>'
        '<div class="field"><label for="aemail">Privacy email</label><input id="aemail" type="email" name="email" required></div>'
        '<div class="field"><label for="aweb">Website (optional)</label><input id="aweb" type="url" name="website"></div>'
        '<button type="submit" class="btn">Add</button></div></form></details>'
    )


def render_queue(state: State, token: str, query: dict[str, list[str]], flash: Flash | None) -> str:
    st, now = tracker.status(state), clock.now()
    unsent_n, forms_n, overdue = len(records.unsent(state)), len(records.forms_waiting(state)), st['overdue']
    counts = stage_counts(state, now)
    id_walls = sum(1 for r in state['requests'].values() if r['state'] == 'id_wall')
    to_read = state.get('to_read') or []
    strip = (
        '<div class="progress-strip">'
        '<a href="/letters" title="Open drafted email letters"><span class="progress-num">' + str(unsent_n) + '</span><span class="progress-lbl">Ready to send</span></a>'
        '<a href="/ledger?stage=waiting" title="View requests waiting for a broker reply"><span class="progress-num">' + str(counts['waiting'] + counts['overdue']) + '</span><span class="progress-lbl">Waiting on brokers</span></a>'
        '<a href="/ledger?stage=closed" title="View requests closed or confirmed deleted"><span class="progress-num">' + str(counts['closed']) + '</span><span class="progress-lbl">Closed / confirmed</span></a>'
        '</div>'
    )
    rows = [
        '<li><div class="queue-meta"><span class="queue-title">Letters ready to send</span><span class="small muted num">' + str(unsent_n) + ' waiting on your letters page</span></div><a class="btn' + (' btn-primary' if unsent_n else '') + '" href="/letters">Open letters</a></li>',
        '<li><div class="queue-meta"><span class="queue-title">Forms waiting for you</span><span class="small muted num">' + str(forms_n) + ' form' + ('s' if forms_n != 1 else '') + ' to submit yourself</span></div><a class="btn' + (' btn-primary' if forms_n else '') + '" href="/forms">Open forms</a></li>',
        '<li><div class="queue-meta"><span class="queue-title">Overdue brokers</span><span class="small muted num">' + str(overdue) + ' past deadline' + ('; ' + str(id_walls) + ' form' + ('s' if id_walls != 1 else '') + ' demanding ID' if id_walls else '') + '</span></div>' + post_button('/chase', token, 'Chase overdue', cls='btn btn-primary' if overdue else 'btn', tip='Draft follow-up reminders and list regulator complaint routes') + '</li>',
    ]
    if to_read:
        rows.append('<li><div class="queue-meta"><span class="queue-title">Mail set aside for you to read</span><span class="small muted num">' + str(len(to_read)) + ' message' + ('s' if len(to_read) != 1 else '') + ' in your mailbox</span></div><a class="btn" href="/replies">Replies</a></li>')
    type_opts = '<option value="">All types</option>' + ''.join('<option value="' + esc(k) + '">' + esc(k) + '</option>' for k in kinds.TYPES)
    warn_box = '<div class="field-check"><input id="accept_warn" type="checkbox" name="accept_warning" value="1"><label for="accept_warn">' + esc(tracker.LETTERS_WARNING) + '</label></div>' if tracker.needs_letters_warning(state) else ''
    more_steps = person.more(state)
    more_html = ('<details><summary>Free privacy steps for where you live</summary><ul class="plain">' + ''.join('<li>' + linkify(s) + '</li>' for s in more_steps) + '</ul></details>') if more_steps else ''
    to_read_html = ('<div class="notice notice-warn"><p><strong>Set aside by an earlier inbox run:</strong></p>' + ''.join('<p class="small">' + esc(line) + '</p>' for line in to_read) + '</div>') if to_read else ''
    body = (
        '<h1>Next actions</h1><p class="lead num">' + esc(st['you']) + ' · ' + str(st['brokers_known']) + ' brokers known (' + str(st['brokers_with_email']) + ' with email) · ' + str(st['requests']) + ' requests on record.</p>'
        + strip + to_read_html + '<ul class="queue-list">' + ''.join(rows) + '</ul><p class="small muted">' + esc(st['note']) + '</p>'
        '<hr><h2>Prepare letters</h2><form method="post" action="/letters/prepare">' + csrf_field(token) +
        '<div class="field-row"><div class="field narrow"><label for="llim">Limit</label><input id="llim" type="number" name="limit" min="1" max="500" value="20"></div>'
        '<div class="field"><label for="lmatch">Name contains (optional)</label><input id="lmatch" type="text" name="match"></div>'
        '<div class="field"><label for="ltype">Type</label><select id="ltype" name="kind">' + type_opts + '</select></div></div>'
        '<div class="field-check"><input id="lreg" type="checkbox" name="registered" value="1"><label for="lreg">Government-registered brokers only for this batch</label></div>'
        + warn_box + '<div class="actions"><button type="submit" class="btn btn-primary" title="Create email drafts for eligible brokers not yet asked">Write deletion letters</button></div></form>'
        '<h2>Prepare forms &amp; refresh list</h2><form method="post" action="/forms/prepare">' + csrf_field(token) +
        '<div class="field-row"><div class="field narrow"><label for="flim">Limit</label><input id="flim" type="number" name="limit" min="1" max="500" value="10"></div>'
        '<div class="field"><label for="fmatch">Name contains (optional)</label><input id="fmatch" type="text" name="match"></div>'
        '<div class="field"><label for="ftype">Type</label><select id="ftype" name="kind">' + type_opts + '</select></div>'
        '<button type="submit" class="btn" title="Create form sheets for brokers without a privacy email address">Prepare form sheets</button></div></form>'
        '<div class="actions">' + post_button('/brokers/refresh', token, 'Refresh broker list', tip='Reload public registries and bundled broker lists') +
        '<a class="btn" href="/ledger" title="View every request and its current status">View full ledger</a></div>'
        + render_broker_tools(state, token, query) + more_html
    )
    return render_page('Queue', body, state, token, 'queue', flash)


def render_letters(state: State, token: str, flash: Flash | None) -> str:
    items, profile, held = records.unsent(state), state['profile'], tracker.held(state)
    if not items:
        return render_page('Letters', '<h1>Letters to send</h1><p class="lead">No email drafts waiting.</p><div class="actions"><a class="btn btn-primary" href="/">Go to queue</a><a class="btn" href="/forms">Check forms</a></div>', state, token, 'letters', flash)
    sl_on = bool(state.get('simplelogin'))
    follow_ups = [item['ref'] for item in items if item['label'] != 'request']
    intro = 'SimpleLogin is on. Review these letters, then run send in the CLI so they go through your alias.' if sl_on else 'Open each draft in your own email app (or copy it), send it, then mark it sent so the clock starts. Automated SMTP/OAuth sending stays CLI-only.'
    held_html = ('<div class="notice notice-warn"><p><strong>Held back:</strong> ' + esc(', '.join(sorted(set(held.values())))) + '</p><p class="small">' + esc(tracker.HELD) + '</p></div>') if held else ''
    toolbar = '<div class="toolbar"><span class="small muted num">' + str(len(items)) + ' letter' + ('s' if len(items) != 1 else '') + ' waiting</span><div class="actions">' + ('' if sl_on else post_button('/letters/sent', token, 'Mark all sent', {'refs': 'all'}, tip='Record all waiting email letters as sent and start reply deadlines')) + '<span class="small muted">Direct send: <code>python fuck_data_brokers.py send</code></span></div></div>'
    sections = []
    for item in items:
        ref, label, to, subject, body_text = item['ref'], item['label'], item['to'], item['subject'], item['body']
        broker = state['brokers'][state['requests'][ref]['broker']]
        name = ref + (':' + label if follow_ups.count(ref) > 1 and label != 'request' else '')
        sender = person.for_broker(profile, broker)['email']
        from_line = '' if sender == profile['email'] else '<div class="small">From: <span class="mono">' + esc(sender) + '</span> ' + copy_btn(sender, 'Copy from', 'Copy From address') + '</div>'
        if sl_on:
            controls = '<div class="actions">' + copy_btn(subject, 'Copy subject', 'Copy subject line') + copy_btn(body_text, 'Copy letter', 'Copy full letter') + post_button('/letters/skip', token, 'Skip', {'text': name}, tip='Skip this broker or set aside this follow-up') + '</div>'
        else:
            mailto_url, too_long = pages.mail_link(to, subject, body_text)
            mail_tip = 'Letter is too long for mailto body — opens addressed with subject so you can paste Copy letter' if too_long else 'Open a pre-filled draft in your default email app'
            controls = '<div class="actions">' + ext_link(mailto_url, 'Open in my mail app', primary=True, tip=mail_tip) + ext_link(pages.gmail_link(to, subject, body_text), 'Open in Gmail', tip='Open a pre-filled draft in Gmail') + copy_btn(to, 'Copy address', 'Copy recipient address') + copy_btn(subject, 'Copy subject', 'Copy subject line') + copy_btn(body_text, 'Copy letter', 'Copy full letter') + post_button('/letters/sent', token, 'Mark sent', {'refs': name}, tip='Record sent and start reply clock') + post_button('/letters/skip', token, 'Skip', {'text': name}, tip='Skip this broker or set aside follow-up') + '</div>'
        tags = ('' if label == 'request' else '<span class="tag">' + esc(records.mail_label(label)) + '</span>') + ('<span class="tag tag-warn tip" title="Added by an assistant and not yet checked">held</span>' if ref in held else '')
        req = state['requests'][ref]
        accent = 'stage-bad' if ref in held else 'stage-draft'
        sections.append('<article class="item ' + accent + '"><div class="item-head"><h2>' + esc(item['broker']) + '</h2><span class="mono small muted">' + esc(name) + '</span>' + tags + '</div><div class="small">To: <span class="mono">' + esc(to) + '</span> · Subject: <strong>' + esc(subject) + '</strong></div>' + from_line + history_line(req) + controls + '<pre class="letter">' + esc(body_text) + '</pre></article>')
    return render_page('Letters', '<h1>Letters to send</h1><p class="lead">' + esc(intro) + '</p>' + held_html + toolbar + ''.join(sections), state, token, 'letters', flash)


def render_forms(state: State, token: str, flash: Flash | None) -> str:
    profile, waiting = state['profile'], records.forms_waiting(state)
    blocked = [r for r in state['requests'].values() if r['state'] == 'form_blocked' and r['broker'] not in set(state.get('skip', ()))]
    if not waiting and not blocked:
        return render_page('Forms', '<h1>Forms to fill in</h1><p class="lead">No broker forms waiting right now.</p><div class="actions"><a class="btn btn-primary" href="/">Prepare more from queue</a></div>', state, token, 'forms', flash)
    loc_btns = ''.join(copy_btn(profile[k], 'Copy ' + lbl) for k, lbl in (('city', 'locality'), ('region', 'region'), ('country', 'country')) if profile.get(k))
    sections = []
    for req in waiting:
        ref, broker = req['ref'], state['brokers'][req['broker']]
        form_url = formcheck.request_form(state, req)
        note, hold = formcheck.saved_check(state, req)
        needs = telecom.form_needs(req['broker'])
        guidance = ''
        if broker.get('regional'):
            lang = 'zh-Hans' if profile['place'] == 'china' else 'zh-Hant'
            guidance = '<p class="small">' + esc(broker['instructions']['en']) + ' ' + esc(broker['instructions'][lang]) + '</p>' + ('<div class="actions">' + ext_link(broker.get('contact_source', ''), 'Provider instructions') + '</div>' if safe_url(broker.get('contact_source', '')) else '')
        elif coverage.instructions(req['broker']):
            guidance = '<p class="small">' + esc(coverage.instructions(req['broker'])) + '</p>'
        phone = (state.get('telecom') or {}).get(req['broker'], {}).get('phone', '')
        copy_row = '' if hold else ('<div class="actions">' + copy_btn(req['body'], 'Copy request text') + '</div>' if regions.private_form(broker, req['broker']) else '<div class="actions">' + copy_btn(profile['name'], 'Copy name') + ''.join(copy_btn(a, 'Copy ' + ('other ' if n else '') + 'email') for n, a in enumerate(person.lookup_emails(profile))) + ('' if broker.get('regional') else loc_btns) + (copy_btn(phone, 'Copy phone') if phone else '') + copy_btn(req['body'], 'Copy request text') + '</div>')
        sections.append(
            '<article class="item ' + ('stage-bad' if hold else 'stage-draft') + '"><div class="item-head"><h2>' + esc(broker['name']) + '</h2><span class="mono small muted">' + esc(ref) + '</span>' + ('<span class="tag tag-wait">reminder</span>' if req.get('reminded') else '') + '</div>'
            '<div class="actions">' + (ext_link(form_url, 'Inspect the page' if hold else 'Open their form', primary=True, tip='Open the broker privacy page in a new tab') if safe_url(form_url) else '<span class="small st-bad">No safe form URL on record.</span>')
            + post_button('/forms/check', token, 'Check required fields', {'ref': ref}, tip='Read the form without cookies or personal details') + '</div>'
            + guidance + ('<p class="small"><strong>What it asks:</strong> ' + esc(note) + '</p>' if note else '') + ('<p class="small"><strong>It needs:</strong> ' + esc(needs) + '.</p>' if needs else '') + history_line(req) + copy_row +
            '<div class="actions">' + post_button('/forms/sent', token, 'Submitted', {'ref': ref}, cls='btn btn-primary', tip='Record form submission and start reply clock')
            + post_button('/forms/noid', token, 'Demands ID', {'ref': ref}, cls='btn btn-danger', tip='Close the tab if they demand ID; continue by email or log refusal')
            + post_button('/forms/problem', token, 'Form broken', {'ref': ref, 'reason': 'broken'}, tip='Draft a follow-up if an email thread exists')
            + post_button('/forms/problem', token, 'Demands extra details', {'ref': ref, 'reason': 'details'}, tip='Decline extra personal details') + '</div>'
            '<pre class="letter">' + esc(req['body']) + '</pre></article>'
        )
    blocked_html = ('<hr><h2>Forms on hold</h2><ul class="plain">' + ''.join('<li><span class="mono">' + esc(r['ref']) + '</span> — ' + esc(state['brokers'][r['broker']]['name']) + ' ' + post_button('/forms/problem', token, 'Resume form', {'ref': r['ref'], 'reason': 'retry'}, tip='Put this form back on your active list') + '</li>' for r in blocked) + '</ul>') if blocked else ''
    return render_page('Forms', '<h1>Forms to fill in</h1><p class="lead">Confirm the page takes privacy requests before entering anything. Do any CAPTCHA yourself. Close the tab if a form asks for ID, then mark it below.</p>' + ''.join(sections) + blocked_html, state, token, 'forms', flash)


def render_replies(state: State, token: str, flash: Flash | None, extra: dict[str, Any] | None = None) -> str:
    extra = extra or {}
    result, candidates, prefill_text, prefill_ref = extra.get('result'), extra.get('candidates') or [], extra.get('text', ''), extra.get('ref', '')
    teach_opts = ''.join('<option value="' + esc(k) + '">' + esc(k) + '</option>' for k in replies.MEANING if k != 'unclear')
    result_html = ''
    if result:
        ans_html = ('<p class="small">Answer drafted' + (' and queued on your <a href="/letters">letters page</a>.' if result['answer'].get('to') else '.') + '</p><div class="actions">' + copy_btn(result['answer']['body'], 'Copy answer') + '</div><pre class="letter">' + esc(result['answer']['body']) + '</pre>') if result.get('answer') else ''
        teach_inline = ('<form method="post" action="/replies/teach">' + csrf_field(token) + '<p class="small">Teach a short phrase (2–12 words, no personal details):</p><div class="field-row"><div class="field"><label for="tkind">Meaning</label><select id="tkind" name="kind">' + teach_opts + '</select></div><div class="field"><label for="tphrase">Phrase from reply</label><input id="tphrase" type="text" name="phrase" required></div><button type="submit" class="btn">Teach</button></div></form>') if result.get('kind') == 'unclear' else ''
        result_html = '<div class="notice"><p><strong>' + esc(result['broker']) + '</strong> <span class="mono small muted">' + esc(result['ref']) + '</span> — <span class="tag">' + esc(result['kind']) + '</span></p><p>' + esc(result['meaning']) + '</p>' + ans_html + teach_inline + '</div>'
    cand_html = ('<div class="notice notice-warn"><p><strong>No reference found in that reply.</strong> It may answer one of these:</p><ul class="plain">' + ''.join('<li>' + post_button('/replies/read', token, 'Use ' + ref, {'ref': ref, 'text': prefill_text}) + ' <span class="small">' + esc(replies.about(state, ref)) + '</span></li>' for ref in candidates) + '</ul></div>') if candidates else ''
    datalist = ''.join('<option value="' + esc(r['ref']) + '">' + esc(state['brokers'].get(r['broker'], {}).get('name', r['broker'])) + '</option>' for r in sorted((r for r in state['requests'].values() if r['state'] not in ('done', 'no_record')), key=lambda r: state['brokers'].get(r['broker'], {}).get('name', '').lower()))
    body = (
        '<h1>Replies</h1><p class="lead">Paste what a broker wrote back. Automated inbox checking (IMAP/OAuth) stays CLI-only: <code>python fuck_data_brokers.py inbox</code>.</p>'
        + result_html + cand_html +
        '<form method="post" action="/replies/read">' + csrf_field(token) +
        '<div class="field"><label for="rref">Request reference (optional if in reply)</label><input id="rref" type="text" name="ref" list="ref-list" value="' + esc(prefill_ref) + '" placeholder="req-1a2b3c4d"><datalist id="ref-list">' + datalist + '</datalist></div>'
        '<div class="field wide"><label for="rtext">Reply text</label><textarea id="rtext" name="text" required>' + esc(prefill_text) + '</textarea></div>'
        '<div class="actions"><button type="submit" class="btn btn-primary" title="Classify this reply and draft the next answer if needed">Read reply</button></div></form>'
        '<details><summary>Teach a reply phrase</summary><form method="post" action="/replies/teach">' + csrf_field(token) +
        '<div class="field-row"><div class="field"><label for="gkind">Meaning</label><select id="gkind" name="kind">' + teach_opts + '</select></div>'
        '<div class="field"><label for="gphrase">Phrase (2–12 words, no personal details)</label><input id="gphrase" type="text" name="phrase" required></div>'
        '<button type="submit" class="btn" title="Save this rule so matching replies classify automatically">Teach</button></div></form></details>'
    )
    return render_page('Replies', body, state, token, 'replies', flash)


def render_ledger(state: State, token: str, query: dict[str, list[str]], flash: Flash | None) -> str:
    q, hide = (query.get('q') or [''])[0].strip(), (query.get('hide') or [''])[0] == '1'
    stage = (query.get('stage') or [''])[0].strip().lower()
    if stage not in ('draft', 'waiting', 'overdue', 'attention', 'closed'):
        stage = ''
    try:
        page = max(1, int((query.get('page') or ['1'])[0]))
    except ValueError:
        page = 1
    st, now = tracker.status(state), clock.now()
    sc = stage_counts(state, now)
    all_rows = tracker.listing(state, text=q, page=1, hide=hide, size=max(1, len(state['requests'])))['rows']
    if stage:
        all_rows = [r for r in all_rows if request_stage(state['requests'][r['ref']], now) == stage]
    size = 100
    pages_n = max(1, -(-len(all_rows) // size))
    page = min(page, pages_n)
    shown_rows = all_rows[(page - 1) * size:page * size]
    counts = ' · '.join(esc(k) + ': ' + str(n) for k, n in sorted(st['by_state'].items(), key=lambda pair: -pair[1]))
    qs = lambda p=1, s=stage, h=hide: '/ledger' + ('?' + urllib.parse.urlencode({k: v for k, v in (('q', q), ('stage', s), ('hide', '1' if h else ''), ('page', str(p) if p > 1 else '')) if v}) if any((q, s, h, p > 1)) else '')
    tabs = ''.join(
        '<a href="' + esc(qs(1, key)) + '" class="' + ('active' if stage == key else '') + '">' + esc(lbl) + ' (' + str(sc[key or 'all']) + ')</a>'
        for key, lbl in (('', 'All'), ('draft', 'Drafts'), ('waiting', 'Waiting'), ('overdue', 'Overdue'), ('attention', 'Needs action'), ('closed', 'Closed'))
    )
    rows = []
    for row in shown_rows:
        req = state['requests'][row['ref']]
        row_accent = stage_css(request_stage(req, now))
        company_cell = '<strong>' + esc(row['company']) + '</strong>' + ('<br><span class="small muted">' + esc(row['shared']) + '</span>' if row['shared'] and not hide else '')
        if hide:
            theirs_cell, note_cell = '<span class="small muted">' + esc(row['theirs']) + '</span>', ''
        else:
            logs = req.get('log') or []
            last = logs[-1] if logs else ''
            theirs_cell = (('<span class="mono small">' + esc(row['theirs']) + '</span> ' if row['theirs'] else '') + '<details class="inline-edit"><summary>' + ('Edit' if row['theirs'] else 'Add') + '</summary><form method="post" action="/ledger/theirs">' + csrf_field(token) + '<input type="hidden" name="ref" value="' + esc(row['ref']) + '"><input type="text" name="number" maxlength="60" value="' + esc(row['theirs']) + '" aria-label="Their reference number"><button type="submit" class="btn">Save</button></form></details>')
            note_cell = ('<details class="inline-edit"><summary>' + esc(last) + '</summary><ul class="log-list">' + ''.join('<li>' + esc(line) + '</li>' for line in logs) + '</ul></details>') if len(logs) > 1 else '<span class="small muted">' + esc(last) + '</span>'
        rows.append('<tr><td class="lead-cell ' + row_accent + '">' + company_cell + '</td><td class="' + state_class(row['state']) + '">' + esc(row['state']) + '</td><td class="num">' + esc(row['sent'] or 'not sent') + '</td><td class="num">' + esc(waiting_label(req, now)) + '</td><td>' + theirs_cell + '</td><td class="mono small">' + esc(row['ref']) + '</td><td>' + note_cell + '</td></tr>')
    pager = ('<div class="pages">' + ('<a href="' + esc(qs(page - 1)) + '">Previous</a>' if page > 1 else '') + '<span class="num muted">Page ' + str(page) + ' of ' + str(pages_n) + '</span>' + ('<a href="' + esc(qs(page + 1)) + '">Next</a>' if page < pages_n else '') + '</div>') if pages_n > 1 else ''
    body = (
        '<h1>Status ledger</h1><p class="lead">' + esc(st['note']) + '</p>' + ('<p class="summary-line">' + counts + '</p>' if counts else '') +
        '<div class="stage-tabs" role="navigation" aria-label="Filter by stage">' + tabs + '</div>'
        '<div class="toolbar"><form class="inline" method="get" action="/ledger">' + ('<input type="hidden" name="hide" value="1">' if hide else '') + ('<input type="hidden" name="stage" value="' + esc(stage) + '">' if stage else '') +
        '<input id="ledger-filter" type="search" name="q" value="' + esc(q) + '" placeholder="Filter requests" aria-label="Filter requests"><button type="submit" class="btn">Filter</button></form>'
        '<a class="btn" href="' + esc(qs(1, stage, not hide)) + '" title="Toggle anonymized view suitable for sharing">' + esc('Show company names' if hide else 'Hide company names (shareable)') + '</a></div>'
        '<div class="table-wrap"><table><thead><tr><th>Company</th><th class="tip" title="Honest status based on actual broker replies">Where it stands</th><th class="num">Sent</th><th class="num tip" title="Days elapsed since sending; flags overdue requests">Waiting</th><th class="tip" title="Ticket number issued by the broker">Their number</th><th class="tip" title="Unique req-XXXXXXXX reference ID">Reference</th><th>Last note</th></tr></thead>'
        '<tbody id="ledger-body">' + (''.join(rows) or '<tr><td colspan="7" class="muted">No matching requests.</td></tr>') + '</tbody></table></div>' + pager
    )
    return render_page('Ledger', body, state, token, 'ledger', flash, wide=True)


def render_stopped() -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Stopped — f*ck_data_brokers</title><link rel="stylesheet" href="/style.css?v=' + ASSET_VERSION + '">'
        '<script src="/app.js?v=' + ASSET_VERSION + '"></script></head><body><main><div class="wrap">'
        '<h1>Stopped</h1><p class="lead">The local server has shut down. You can close this tab.</p>'
        '<p class="small muted">Run <code>python fuck_data_brokers.py ui</code> or double-click <code>launch_fdb_ui.bat</code> to start it again.</p>'
        '</div></main></body></html>'
    )


# ---------------------------------------------------------------------------
# POST handlers (zero mail credentials; alias_domain/own_domain stay CLI-only)
# ---------------------------------------------------------------------------

def handle_setup_post(form: dict[str, str]) -> tuple[str, tuple[str, str]]:
    def apply(state: State) -> str:
        existing = state.get('profile') or {}
        profile = person.set_profile(
            state, form.get('name', ''), form.get('email', ''), form.get('city', ''), form.get('region', ''),
            form.get('country', ''), form.get('place', ''), form.get('email2', ''), form.get('reply_only') == '1',
            existing.get('alias_domain', ''), existing.get('own_domain', ''),
        )
        if person.law_of(state) in templates.GERMAN_LAWS:
            if form.get('german') == '1':
                profile['language'] = 'de'
            else:
                profile.pop('language', None)
        rewritten = tracker.redraft(state)
        return 'Saved your details.' + (' ' + str(len(rewritten)) + ' unsent letter' + ('s' if len(rewritten) != 1 else '') + ' rewritten.' if rewritten else '')
    return '/', ('ok', mutate(apply))


def handle_settings_post(form: dict[str, str]) -> tuple[str, tuple[str, str]]:
    def apply(state: State) -> str:
        person.need_profile(state)
        roster.business(state, form.get('business') == '1')
        roster.registered(state, form.get('registered') == '1')
        roster.app_policy(state, form.get('avoid_apps') == '1')
        return 'Saved choices.'
    return '/setup', ('ok', mutate(apply))


def handle_prepare_letters(form: dict[str, str]) -> tuple[str, tuple[str, str]]:
    limit, match, kind, reg, ok = parse_limit(form.get('limit', '20'), 20), form.get('match', '').strip(), form.get('kind', '').strip(), form.get('registered') == '1', form.get('accept_warning') == '1'

    def apply(state: State) -> tuple[str, tuple[str, str]]:
        person.need_profile(state)
        if not state['brokers']:
            roster.load_brokers(state)
        if tracker.needs_letters_warning(state) and not ok:
            return '/', ('warn', 'Nothing was written. Tick the box confirming: ' + tracker.LETTERS_WARNING)
        if ok:
            tracker.accept_letters_warning(state)
        made = tracker.prepare(state, limit, match, registered=reg, kind=kind)
        return ('/letters', ('ok', 'Wrote ' + str(len(made)) + ' letter' + ('s' if len(made) != 1 else '') + '.')) if made else ('/', ('', 'No new letters to write for that filter.'))
    return mutate(apply)


def handle_prepare_forms(form: dict[str, str]) -> tuple[str, tuple[str, str]]:
    limit, match, kind = parse_limit(form.get('limit', '10'), 10), form.get('match', '').strip(), form.get('kind', '').strip()

    def apply(state: State) -> tuple[str, tuple[str, str]]:
        person.need_profile(state)
        if not state['brokers']:
            roster.load_brokers(state)
        tracker.prepare_forms(state, limit, match, kind=kind)
        n = len(records.forms_waiting(state))
        return ('/forms', ('ok', str(n) + ' form' + ('s' if n != 1 else '') + ' waiting for you.')) if n else ('/', ('', 'No form-only brokers waiting for that filter.'))
    return mutate(apply)


def handle_skip_broker(form: dict[str, str], back: str) -> tuple[str, Flash]:
    text, undo = form.get('text', '').strip(), form.get('undo') == '1'
    dest = form.get('back', '') if form.get('back', '') in ('/', '/letters') else back

    def apply(state: State) -> tuple[str, UndoAction | None]:
        out = roster.skip_brokers(state, text, undo=undo)
        if 'set_aside' in out:
            return 'Set aside: ' + (', '.join(out['set_aside']) or 'nothing') + '.', None
        names = out['brokers']
        msg = ('Stopped skipping ' if undo else 'Skipping ') + ', '.join(names[:5]) + ('.' if len(names) <= 5 else ' and ' + str(len(names) - 5) + ' more.')
        undo_btn = ('/brokers/skip', {'text': names[0], 'undo': '1', 'back': dest}, 'Undo skip') if (not undo and len(names) == 1) else None
        return msg, undo_btn
    msg, undo_btn = mutate(apply)
    return dest, ('ok', msg, undo_btn)


def handle_chase() -> tuple[str, tuple[str, str]]:
    def apply(state: State) -> str:
        out = tracker.chase(state)
        parts = ['Wrote ' + str(len(out['reminders'])) + ' reminder' + ('s' if len(out['reminders']) != 1 else '') + '.'] if out['reminders'] else []
        parts.extend(i['broker'] + ' ' + i['why'] + '. Complain to ' + i['regulator'] + '. ' + i['how'] for i in out['complaints'])
        return '\n'.join(parts) or 'Nobody to chase today. Come back when they are late.'
    return '/', ('ok', mutate(apply))


def handle_mark_sent(form: dict[str, str], back: str) -> tuple[str, tuple[str, str]]:
    raw = (form.get('refs') or form.get('ref') or '').strip()
    refs = ['all'] if raw == 'all' else raw.split()
    if not refs:
        raise errors.Oops('No reference given.')
    return back, ('ok', 'Marked as sent: ' + (', '.join(mutate(lambda s: tracker.record_sent(s, refs))) or 'nothing') + '.')


def handle_form_check(form: dict[str, str]) -> tuple[str, tuple[str, str]]:
    out = mutate(lambda s: formcheck.form_check(s, form.get('ref', '').strip()))
    return '/forms', ('warn' if out['needs'] or out['made_with'] == 'unknown' else 'ok', out['broker'] + ': ' + out['meaning'])


# ---------------------------------------------------------------------------
# Single-threaded HTTP server with bootstrap cookie auth & idle timeout
# ---------------------------------------------------------------------------

class LocalServer(HTTPServer):
    allow_reuse_address = os.name != 'nt'

    def server_bind(self) -> None:
        if os.name == 'nt' and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], idle_timeout: float = IDLE_TIMEOUT) -> None:
        super().__init__(server_address, handler_cls)
        self.timeout = 0.5
        self.port = int(self.server_address[1])
        self.bootstrap_token: str | None = secrets.token_urlsafe(32)
        self.session_token = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)
        self.idle_timeout = idle_timeout
        self.last_activity = time.monotonic()
        self.stopped = False
        self._flash: dict[str, Flash] = {}

    def put_flash(self, kind: str, message: str, undo: UndoAction | None = None) -> str:
        fid = secrets.token_urlsafe(12)
        if len(self._flash) >= MAX_FLASH_ITEMS:
            self._flash.pop(next(iter(self._flash)))
        self._flash[fid] = (kind, message, undo)
        return fid

    def pop_flash(self, fid: str) -> Flash | None:
        return self._flash.pop(fid, None) if fid and SAFE_FLASH_ID.fullmatch(fid) else None


class Handler(BaseHTTPRequestHandler):
    server: LocalServer  # type: ignore[assignment]

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(SOCKET_TIMEOUT)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _security_headers(self, cache: str = 'no-store') -> None:
        self.send_header('Content-Security-Policy', CSP)
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cache-Control', cache)
        self.send_header('Connection', 'close')
        self.close_connection = True

    def _send_bytes(self, code: int, content_type: str, body: bytes, cache: str = 'no-store') -> None:
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self._security_headers(cache)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body: str, code: int = 200) -> None:
        self._send_bytes(code, 'text/html; charset=utf-8', body.encode('utf-8'))

    def _redirect(self, path: str, flash: tuple[Any, ...] | None = None, set_cookie: str = '') -> None:
        if flash:
            undo = flash[2] if len(flash) > 2 else None
            path += ('&' if '?' in path else '?') + 'm=' + self.server.put_flash(flash[0], flash[1], undo)
        self.send_response(303)
        self.send_header('Location', path)
        if set_cookie:
            self.send_header('Set-Cookie', set_cookie)
        self._security_headers('no-store')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _check_host(self) -> bool:
        if not valid_host(self.headers.get('Host'), self.server.port):
            self._send_bytes(403, 'text/plain; charset=utf-8', b'Forbidden: invalid Host header.')
            return False
        return True

    def _drain_small_body(self) -> None:
        try:
            length = int(self.headers.get('Content-Length') or '0')
        except ValueError:
            return
        if 0 < length <= MAX_BODY_BYTES:
            self.rfile.read(length)

    def _check_auth(self) -> bool:
        raw = self.headers.get('Cookie') or ''
        if raw:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw)
            except http.cookies.CookieError:
                jar = http.cookies.SimpleCookie()
            morsel = jar.get(COOKIE_NAME)
            if morsel and hmac.compare_digest(morsel.value, self.server.session_token):
                return True
        if self.command == 'POST':
            self._drain_small_body()
        self._send_bytes(403, 'text/plain; charset=utf-8', b'Forbidden: open the launch URL printed in the terminal.')
        return False

    def _read_form(self) -> dict[str, str] | None:
        if self.headers.get('Transfer-Encoding'):
            self._send_bytes(400, 'text/plain; charset=utf-8', b'Transfer-Encoding is not supported.')
            return None
        ctype = (self.headers.get('Content-Type') or '').split(';', 1)[0].strip().lower()
        if ctype != 'application/x-www-form-urlencoded':
            self._drain_small_body()
            self._send_bytes(415, 'text/plain; charset=utf-8', b'Unsupported Content-Type.')
            return None
        try:
            length = int(self.headers.get('Content-Length') or '0')
        except ValueError:
            length = -1
        if length < 0:
            self._send_bytes(400, 'text/plain; charset=utf-8', b'Bad Content-Length.')
            return None
        if length > MAX_BODY_BYTES:
            self._send_bytes(413, 'text/plain; charset=utf-8', b'Request too large.')
            return None
        if not valid_origin(self.headers, self.server.port):
            if length:
                self.rfile.read(length)
            self._send_bytes(403, 'text/plain; charset=utf-8', b'Forbidden: invalid Origin.')
            return None
        raw = self.rfile.read(length).decode('utf-8', errors='replace') if length else ''
        form = {k: v[-1] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        if not hmac.compare_digest(form.get('csrf', ''), self.server.csrf_token):
            self._send_bytes(403, 'text/plain; charset=utf-8', b'Forbidden: invalid or missing CSRF token.')
            return None
        return form

    def _error_page(self, code: int, message: str) -> None:
        try:
            state = storage.load()
        except errors.Oops:
            state = {'profile': None, 'brokers': {}, 'requests': {}}
        self._send_html(render_page('Error', '<h1>Error</h1><p>' + esc(message) + '</p><p><a class="btn" href="/">Back to queue</a></p>', state, self.server.csrf_token, ''), code=code)

    def do_GET(self) -> None:
        if not self._check_host():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        auth_param = (query.get('auth') or [''])[0]
        if path == '/' and auth_param:
            expected = self.server.bootstrap_token
            if expected and hmac.compare_digest(auth_param, expected):
                self.server.bootstrap_token = None
                self.server.last_activity = time.monotonic()
                cookie = COOKIE_NAME + '=' + self.server.session_token + '; HttpOnly; SameSite=Strict; Path=/'
                self._redirect('/', set_cookie=cookie)
                return
            self._send_bytes(403, 'text/plain; charset=utf-8', b'Forbidden: launch token invalid or already used.')
            return
        if not self._check_auth():
            return
        self.server.last_activity = time.monotonic()
        if path == '/style.css':
            self._send_bytes(200, 'text/css; charset=utf-8', STYLE_CSS.encode('utf-8'), cache='private, max-age=3600')
            return
        if path == '/app.js':
            self._send_bytes(200, 'application/javascript; charset=utf-8', APP_JS.encode('utf-8'), cache='private, max-age=3600')
            return
        flash = self.server.pop_flash((query.get('m') or [''])[0])
        try:
            state = storage.load()
        except errors.Oops as problem:
            self._error_page(500, str(problem))
            return
        if not state.get('profile') and path != '/setup':
            self._redirect('/setup', flash)
            return
        token = self.server.csrf_token
        views: dict[str, Callable[[], str]] = {
            '/': lambda: render_queue(state, token, query, flash),
            '/setup': lambda: render_setup(state, token, flash),
            '/letters': lambda: render_letters(state, token, flash),
            '/forms': lambda: render_forms(state, token, flash),
            '/replies': lambda: render_replies(state, token, flash),
            '/ledger': lambda: render_ledger(state, token, query, flash),
        }
        view = views.get(path)
        if view:
            self._send_html(view())
        else:
            self._error_page(404, 'Page not found.')

    def do_POST(self) -> None:
        if not self._check_host() or not self._check_auth():
            return
        form = self._read_form()
        if form is None:
            return
        self.server.last_activity = time.monotonic()
        path = urllib.parse.urlsplit(self.path).path
        if path == '/quit':
            self._send_html(render_stopped())
            self.server.stopped = True
            return
        if path == '/replies/read':
            self._post_read_reply(form)
            return
        routes: dict[str, Callable[[], tuple[str, tuple[Any, ...]]]] = {
            '/setup': lambda: handle_setup_post(form),
            '/settings': lambda: handle_settings_post(form),
            '/letters/prepare': lambda: handle_prepare_letters(form),
            '/forms/prepare': lambda: handle_prepare_forms(form),
            '/brokers/refresh': lambda: ('/', ('ok', 'Loaded {in_registry:,} entries ({new:,} new, {with_email:,} with email).'.format(**mutate(roster.load_brokers, keep_current=False)))),
            '/brokers/skip': lambda: handle_skip_broker(form, '/'),
            '/brokers/add': lambda: ('/', ('ok', 'Added ' + form.get('name', '').strip() + ' (' + mutate(lambda s: roster.add_broker(s, form.get('name', '').strip(), form.get('email', '').strip(), form.get('website', '').strip())) + ').')),
            '/chase': handle_chase,
            '/letters/sent': lambda: handle_mark_sent(form, '/letters'),
            '/letters/skip': lambda: handle_skip_broker(form, '/letters'),
            '/forms/check': lambda: handle_form_check(form),
            '/forms/sent': lambda: handle_mark_sent(form, '/forms'),
            '/forms/noid': lambda: ('/forms', ('ok', (lambda o: o['broker'] + ': ' + o['meaning'])(mutate(lambda s: tracker.form_demands_id(s, form.get('ref', '').strip()))))),
            '/forms/problem': lambda: ('/forms', ('ok', (lambda o: o['broker'] + ': ' + o['meaning'])(mutate(lambda s: tracker.form_problem(s, form.get('ref', '').strip(), form.get('reason', '').strip()))))),
            '/replies/teach': lambda: ('/replies', ('ok', 'Learned. Rules you taught it: ' + str(mutate(lambda s: replies.teach(s, form.get('kind', '').strip(), form.get('phrase', '').strip()))['rules_you_taught']) + '.')),
            '/ledger/theirs': lambda: ('/ledger', ('ok', (lambda r: 'Noted: ' + r['ref'] + ' is ' + r['their_ref'] + ' to them.')(mutate(lambda s: tracker.set_their_ref(s, form.get('ref', '').strip(), form.get('number', '').strip()))))),
        }
        handler = routes.get(path)
        if not handler:
            self._error_page(404, 'Page not found.')
            return
        fallback = '/' + path.split('/', 2)[1] if '/' in path[1:] else path
        if fallback in ('/brokers', '/chase'):
            fallback = '/'
        try:
            dest, flash = handler()
        except errors.Oops as problem:
            self._redirect(fallback, ('err', str(problem)))
            return
        self._redirect(dest, flash)

    def _post_read_reply(self, form: dict[str, str]) -> None:
        ref, text = form.get('ref', '').strip(), form.get('text', '')
        try:
            result = mutate(lambda state: replies.read_reply(state, ref or None, text))
        except errors.Oops as problem:
            state = storage.load()
            candidates = replies.maybe_refs(state, text) if (text.strip() and not ref and not replies.find_ref(state, text)) else []
            self._send_html(render_replies(state, self.server.csrf_token, ('err', str(problem), None), {'candidates': candidates, 'text': text, 'ref': ref}), code=400)
            return
        self._send_html(render_replies(storage.load(), self.server.csrf_token, None, {'result': result}))


def create_server(port: int = 0, host: str = '127.0.0.1', idle_timeout: float = IDLE_TIMEOUT) -> LocalServer:
    if host != '127.0.0.1':
        raise errors.Oops('The local web UI only binds to 127.0.0.1.')
    try:
        return LocalServer(('127.0.0.1', port), Handler, idle_timeout=idle_timeout)
    except OSError as problem:
        raise errors.Oops('Could not listen on 127.0.0.1:' + str(port) + ': ' + str(problem)) from None


def serve(port: int = 0, open_browser: bool = True, host: str = '127.0.0.1', idle_timeout: float = IDLE_TIMEOUT) -> int:
    server = create_server(port=port, host=host, idle_timeout=idle_timeout)
    url = 'http://127.0.0.1:' + str(server.port) + '/?auth=' + (server.bootstrap_token or '')
    print('Local web UI running at http://127.0.0.1:' + str(server.port) + '/')
    print('One-time browser launch link: ' + url)
    print('No mail credentials are used here. Stops after 30 minutes idle, "Stop server", or Ctrl+C.')
    if hasattr(signal, 'SIGTERM'):
        try:
            signal.signal(signal.SIGTERM, lambda _sig, _frame: setattr(server, 'stopped', True))
        except ValueError:
            pass
    if open_browser:
        webbrowser.open(url)
    try:
        while not server.stopped:
            server.handle_request()
            if server.idle_timeout > 0 and time.monotonic() - server.last_activity >= server.idle_timeout:
                print('\nStopped after inactivity.')
                break
    except KeyboardInterrupt:
        print('\nStopping local server.')
    finally:
        server.server_close()
    return 0
