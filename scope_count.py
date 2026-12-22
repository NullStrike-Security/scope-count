#!/usr/bin/env python3
# Copyright (c) 2026 NullStrike Security. https://nullstrikesecurity.com
"""Count the web scope of a code repository before a penetration test scoping call.

Runs on your own machine. It reads files and prints counts. It opens no network connection, writes no
file, and never prints source code, route paths or secrets.

    python3 scope_count.py .

Layout of this file:
    1. Config and ignore rules
    2. Text helpers (comments, brackets, string literals)
    3. File walker
    4. Results and deduplication
    5. Framework registry
    6. Framework parsers (to add one: write a function, add a FRAMEWORKS line)
    7. API specs (OpenAPI, GraphQL)
    8. Feature markers (auth, uploads, real-time, tenancy)
    9. Stack detector and scan
   10. Output
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from bisect import bisect_right
from collections import Counter, defaultdict

VERSION = "1.1.0"

# ---------------------------------------------------------------------------------------------------
# 1. Config and ignore rules
# ---------------------------------------------------------------------------------------------------

TEST_DIRS = {"test", "tests", "__tests__", "spec", "e2e"}
SKIP_DIRS = TEST_DIRS | {
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".nuxt", "out", "target", "bin", "obj",
    "__pycache__", "venv", ".venv", "coverage",
    # Generated copies of the same routes, which would be counted twice.
    ".svelte-kit", ".output", ".vercel", ".turbo", ".tox", "site-packages",
}
# Skipped folders that are never the user's own code, so they are not worth a warning.
NEVER_SOURCE = {".git", "node_modules", "__pycache__", "venv", "coverage", "site-packages"} | {
    d for d in SKIP_DIRS if d.startswith(".")}

TEST_FILE = re.compile(
    r"\.(?:test|spec|stories|cy)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$|\.min\.js$|^test_.*\.py$|_test\.(?:py|go)$"
    r"|^conftest\.py$|_(?:spec|test)\.rb$|Tests?\.(?:java|kt|cs|php)$")

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js", ".mts": "js",
    ".cts": "js", ".vue": "js", ".svelte": "js", ".mdx": "js", ".md": "md",
    ".py": "python", ".go": "go", ".java": "jvm", ".kt": "jvm", ".cs": "dotnet", ".cshtml": "dotnet",
    ".razor": "dotnet", ".rb": "ruby", ".php": "php", ".rs": "rust",
    ".graphql": "graphql", ".gql": "graphql", ".json": "data", ".yaml": "data", ".yml": "data",
}
MAX_CODE_BYTES = 2 * 1024 * 1024
MAX_DATA_BYTES = 20 * 1024 * 1024

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
EXTRA_METHODS = ("HEAD", "OPTIONS", "TRACE", "CONNECT")
ANY = "ANY"  # the code accepts every method, or does not say which

# ---------------------------------------------------------------------------------------------------
# 2. Text helpers
#    Every pattern below is linear: alternatives never overlap and nothing nests two open-ended repeats.
# ---------------------------------------------------------------------------------------------------

_DQ = r'"(?:\\.|[^"\\\n])*"'
_SQ = r"'(?:\\.|[^'\\\n])*'"
_BT = r"`(?:\\.|[^`\\])*(?:`|\Z)"
_TQ = r'"""(?:.*?)(?:"""|\Z)'
_BLOCK = r"/\*.*?(?:\*/|\Z)"
_LINE = r"//[^\n]*"


def _strip_re(comments, strings):
    return re.compile(r"(?P<c>%s)|\\.|%s" % ("|".join(comments), "|".join(strings)), re.S)


STRIP = {
    "js": _strip_re([_LINE, _BLOCK], [_DQ, _SQ, _BT]),
    "go": _strip_re([_LINE, _BLOCK], [_DQ, _SQ, r"`[^`]*(?:`|\Z)"]),
    "jvm": _strip_re([_LINE, _BLOCK], [_TQ, _DQ, _SQ]),
    "dotnet": _strip_re([_LINE, _BLOCK, r"@\*.*?(?:\*@|\Z)"], [_TQ, _DQ, _SQ]),
    "rust": _strip_re([_LINE, _BLOCK, r"'(?=[A-Za-z_]\w*\b(?!'))"], [_DQ, r"'(?:\\.|[^'\\\n])'"]),
    "php": _strip_re([_LINE, _BLOCK, r"#(?!\[)[^\n]*"], [_DQ, _SQ]),
    "ruby": _strip_re([r"^=begin\b.*?(?:^=end\b|\Z)", r"(?<![\w\"'&?])#(?!\{)[^\n]*"], [_DQ, _SQ]),
    # Triple-quoted text goes too: docstrings often hold example routes.
    "python": _strip_re([r"#[^\n]*", r'"""(?:\\.|[^\\])*?(?:"""|\Z)', r"'''(?:\\.|[^\\])*?(?:'''|\Z)"], [_DQ, _SQ]),
    "graphql": _strip_re([r"#[^\n]*", _TQ, _DQ], [r"(?!)"]),
}
STRIP["ruby"] = re.compile(STRIP["ruby"].pattern, re.S | re.M)
_NOT_NL = re.compile(r"[^\n]")


def strip_comments(text, lang):
    """Blank out comments but keep every offset and line number the same."""
    pattern = STRIP.get(lang)
    if not pattern:
        return text
    return pattern.sub(lambda m: _NOT_NL.sub(" ", m.group()) if m.group("c") is not None else m.group(), text)


_TOKENS = re.compile(r"%s|%s|%s|[()\[\]{},]" % (_DQ, _SQ, _BT), re.S)
_LITERAL = re.compile(r"""\s*(?:[rRbBuUfF]{1,2}|[@$]{1,2})?(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|`((?:\\.|[^`\\])*)`)""", re.S)
_SPACE = re.compile(r"\s*")
SCAN_LIMIT = 200000
SCAN_LIMIT_BROKEN = 1000        # once a file has shown many brackets that never close
_unclosed = {"text": None, "count": 0}


def close_of(text, start):
    """text[start] opens a bracket. Return the index just after its partner, or None."""
    depth = 0
    if _unclosed["text"] is not text:
        _unclosed.update(text=text, count=0)
    limit = SCAN_LIMIT if _unclosed["count"] < 20 else SCAN_LIMIT_BROKEN
    for m in _TOKENS.finditer(text, start, min(len(text), start + limit)):
        c = m.group()
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth <= 0:
                return m.end()
    _unclosed["count"] += 1
    return None


def split_args(text, start, end):
    """Split text[start:end] on its top-level commas. Returns (start, end) spans, blanks dropped."""
    spans, depth, at = [], 0, start
    for m in _TOKENS.finditer(text, start, end):
        c = m.group()
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((at, m.start()))
            at = m.end()
    spans.append((at, end))
    return [(a, b) for a, b in spans if text[a:b].strip()]


def skip_ws(text, pos):
    return _SPACE.match(text, pos).end()


def call_at(text, pos):
    """If a call's '(' follows pos, return (args, end). A TypeScript <generic> before it is skipped."""
    pos = skip_ws(text, pos)
    if text[pos:pos + 1] == "<":
        depth = 0
        for i in range(pos, min(len(text), pos + 3000)):
            if text[i] == "<":
                depth += 1
            elif text[i] == ">" and text[i - 1] != "=":
                depth -= 1
                if depth == 0:
                    pos = skip_ws(text, i + 1)
                    break
    if text[pos:pos + 1] != "(":
        return None
    end = close_of(text, pos)
    return (split_args(text, pos + 1, end - 1), end) if end else None


def literal(text, span):
    """The value if the whole span is one string literal, else None."""
    m = _LITERAL.match(text, span[0], span[1])
    if not m or text[m.end():span[1]].strip():
        return None
    return next(g for g in m.groups() if g is not None)


def literals(text, span):
    """Every string literal inside the span."""
    return [next(g for g in m.groups() if g is not None)
            for m in _LITERAL.finditer(text, span[0], span[1])]


def path_value(text, span):
    """Path written in an argument. '~' marks a part built at runtime; None means nothing is readable."""
    value = literal(text, span)
    if value is None:
        found = literals(text, span)
        if not found or text[span[0]:span[1]].lstrip()[:1] in "([{" or "=>" in text[span[0]:span[1]]:
            return None
        value = "~" + "~".join(found)
    return re.sub(r"\$\{[^}]*\}", "~", value)


def keyword(text, args, *names):
    """Span of a named argument: name=value or name: value."""
    pattern = re.compile(r"\s*[\"']?(?:%s)[\"']?\s*(?:=>|=(?!=)|:(?!:))" % "|".join(names))
    for a, b in args:
        m = pattern.match(text, a, b)
        if m:
            return (m.end(), b)
    return None


def http_methods(text):
    found = re.findall(r"(?<![A-Za-z])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?![A-Za-z])", text.upper())
    return list(dict.fromkeys(found))


class Ranges:
    """Path prefixes that apply to a stretch of a file, such as a route group's body."""

    def __init__(self):
        self.items = []

    def add(self, start, end, prefix):
        self.items.append((start, end, prefix))

    def at(self, pos):
        return "".join(join("", p) for s, e, p in sorted(self.items) if s < pos < e and p)


def join(prefix, path):
    path = path or ""
    if not path:
        return prefix
    return prefix.rstrip("/") + "/" + path.lstrip("/")


# ---------------------------------------------------------------------------------------------------
# 3. File walker (read only)
# ---------------------------------------------------------------------------------------------------

class Repo:
    def __init__(self, root, excludes=()):
        self.root = os.path.abspath(root)
        self.exclude_names, self.exclude_paths = set(), set()
        for e in excludes:
            e = e.replace("\\", "/").strip()
            if os.path.isabs(e):
                e = os.path.relpath(e, self.root).replace("\\", "/")
            e = os.path.normpath(e).replace("\\", "/")
            (self.exclude_paths if "/" in e else self.exclude_names).add(e)
        self.files, self.skipped_dirs = [], []
        self.unreadable = 0
        self.read_ok = set()
        self._walk()
        self.file_set = set(self.files)

    def _error(self, _exc):
        self.unreadable += 1

    def _walk(self):
        for folder, dirs, names in os.walk(self.root, onerror=self._error, followlinks=False):
            rel = os.path.relpath(folder, self.root).replace(os.sep, "/")
            rel = "" if rel == "." else rel + "/"
            keep = []
            for d in sorted(dirs):
                path = rel + d
                if d.lower() in SKIP_DIRS or d in self.exclude_names or path in self.exclude_paths:
                    self.skipped_dirs.append(path)
                elif not os.path.islink(os.path.join(folder, d)):
                    keep.append(d)
            dirs[:] = keep
            self.files.extend(rel + n for n in sorted(names))

    def read(self, rel):
        """File text, or None when it is binary, too large, a link, or cannot be read."""
        full = os.path.join(self.root, *rel.split("/"))
        limit = MAX_DATA_BYTES if LANG_BY_EXT.get(ext_of(rel)) == "data" else MAX_CODE_BYTES
        try:
            info = os.lstat(full)
            if not stat.S_ISREG(info.st_mode):
                return None
            if info.st_size > limit:
                self.read_ok.discard(rel)
                return None
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            return None
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", "replace")
        elif b"\0" in data[:8192]:
            return None
        else:
            text = data.decode("utf-8-sig", "replace")
        self.read_ok.add(rel)
        return text.replace("\r\n", "\n")


def ext_of(rel):
    return os.path.splitext(rel)[1].lower()


def parent(rel):
    return rel.rpartition("/")[0]


def base(rel):
    return rel.rpartition("/")[2]


# ---------------------------------------------------------------------------------------------------
# 4. Results and deduplication
# ---------------------------------------------------------------------------------------------------

_PARAM = re.compile(
    r"\[\[?[^\]/]*\]?\]"                          # [id] [[...slug]]
    r"|\{[^{}/]*(?:\{[^{}]*\}[^{}/]*)*\}"          # {id} {id:[0-9]{3}}
    r"|<[^<>/]*>"                                  # <int:id>
    r"|(?<![\w}\]])[:][A-Za-z_]\w*(?:\([^()]*\))?[?*+]?"  # :id :id(\d+)
    r"|\*\w*")
_LOCALE = re.compile(r"^/(?:\[+(?:locale|lang|lng|language)\]+|:(?:locale|lang|lng|language)\b\??|\{_?(?:locale|lang|language)\??\})(?=/|$)")


def normalize(path):
    """One shape per route: parameter names, doubled slashes and trailing slashes do not matter."""
    path = _PARAM.sub("{}", path if path.startswith("/") else "/" + path)
    path = re.sub(r"/{2,}", "/", path)
    return path.rstrip("/") or "/"


def is_dynamic(path):
    # A leading /[locale] only picks the language, so it does not make a page dynamic.
    return "{}" in normalize(_LOCALE.sub("", path) or "/")


class App:
    """A folder with its own manifest or config, holding one or more detected stacks."""

    def __init__(self, root):
        self.root = root
        self.frameworks = {}           # framework id -> Framework
        self.variants = defaultdict(set)

    def langs(self):
        return {f.lang for f in self.frameworks.values()}


class Hit:
    __slots__ = ("kind", "method", "path", "app", "file", "line", "parser")

    def __init__(self, kind, method, path, app, file, line, parser):
        self.kind, self.method, self.path = kind, method, path
        self.app, self.file, self.line, self.parser = app, file, line, parser


class Results:
    """Keeps the first hit for each unique key."""

    def __init__(self):
        self.hits = {}                      # key -> Hit
        self.files = defaultdict(dict)      # marker -> {file: line}
        self.notes = []

    def add(self, key, hit):
        self.hits.setdefault(key, hit)

    def mark(self, marker, file, line):
        self.files[marker].setdefault(file, line)

    def of(self, *kinds):
        return [h for h in self.hits.values() if h.kind in kinds]


class Source:
    """One source file plus the app it belongs to. Parsers report what they find through it."""

    def __init__(self, rel, lang, raw, app, scan):
        self.rel, self.lang, self.raw, self.app, self.scan = rel, lang, raw, app, scan
        self.text = strip_comments(raw, lang)
        self.sub = rel[len(app.root) + 1:] if app and app.root else rel
        self.parser = ""
        self._lines = None

    def line(self, pos):
        if self._lines is None:
            self._lines = [m.start() for m in re.finditer("\n", self.raw)]
        return bisect_right(self._lines, pos - 1) + 1

    def add(self, kind, method, path, pos, scope=""):
        """scope: '' when path is the full path in this app, else a name that keeps equal
        relative paths of different routers apart (two routers may both define '/')."""
        line = self.line(pos)
        if path is None:
            key = (kind, self.app.root, self.rel, pos, method)
        else:
            if "~" in path:
                scope = scope or self.rel
            key = (kind, self.app.root, scope, method, normalize(path))
        self.scan.results.add(key, Hit(kind, method, path, self.app.root, self.rel, line, self.parser))

    def route(self, methods, path, pos, scope="", page=False):
        """page: the handler returns HTML. Its GET side is a page, the rest are endpoints."""
        methods = [m.upper() for m in methods] or [ANY]
        for method in dict.fromkeys("DELETE" if m == "DEL" else m for m in methods):
            if page and method in ("GET", "HEAD", ANY):
                self.add("page", "", path, pos, scope)
            else:
                self.add("api", ANY if method == "ALL" else method, path, pos, scope)

    def socket(self, pos, path=None, scope=""):
        self.add("ws", "", path, pos, scope or self.rel)

    def mount(self, path, pos):
        if path:
            self.add("mount", "", path, pos, self.rel)

    def library_routes(self, pos):
        """A library adds its own routes here, so the source does not show how many."""
        self.add("library", "", None, pos)


# ---------------------------------------------------------------------------------------------------
# 5. Framework registry
#    manifest: found in the language's manifest file. imports: found in source, for repos without one.
#    configs: files that mark an app folder on their own. See FRAMEWORKS below the parsers.
# ---------------------------------------------------------------------------------------------------

class Framework:
    def __init__(self, fid, name, lang, parser, manifest=(), imports=None, configs=()):
        self.id, self.name, self.lang, self.parser = fid, name, lang, parser
        self.manifest = manifest
        self.imports = re.compile(imports, re.M) if imports else None
        self.configs = re.compile(r"^(?:%s)$" % "|".join(configs)) if configs else None


# ---------------------------------------------------------------------------------------------------
# 6. Framework parsers. Each takes a Source and reports routes. Order: JS, Python, Go, JVM, .NET,
#    Ruby, PHP, Rust.
# ---------------------------------------------------------------------------------------------------

# --- JS: file-based routers ---------------------------------------------------------------------------

_EXPORT_VERB = re.compile(r"\bexport\s+(?:async\s+)?(?:function\s*\*?|const|let|var)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|fallback)\b")
_EXPORT_LIST = re.compile(r"\bexport\s+(?:const|let|var)?\s*\{([^{}]*)\}")
_DEFAULT_EXPORT = re.compile(r"\bexport\s+default\b|\bexport\s*\{[^{}]*\bdefault\b[^{}]*\}|\bmodule\.exports\b")


def exported_methods(text):
    found = _EXPORT_VERB.findall(text)
    for names in _EXPORT_LIST.findall(text):
        for name in names.split(","):
            last = re.split(r"\bas\b|:", name)[-1].strip()
            if last in METHODS + EXTRA_METHODS or last == "fallback":
                found.append(last)
    return [ANY if f == "fallback" else f for f in dict.fromkeys(found)] or [ANY]


def handled_methods(text):
    """Methods a catch-all handler compares against: req.method === 'POST', case 'POST'."""
    found = re.findall(r"\bmethod\b\s*[!=]==?\s*[\"'](\w+)[\"']|\bcase\s+[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", text)
    return [m for m in dict.fromkeys(a.upper() or b for a, b in found) if m in METHODS] or [ANY]


def parse_next(src):
    parts = src.sub.split("/")
    if parts[0] == "src":
        parts = parts[1:]
    if len(parts) < 2:
        return next_actions(src)
    stem, ext = os.path.splitext(parts[-1])
    if parts[0] == "app":
        folders = parts[1:-1]
        if stem in ("page", "route") and ext != ".vue":
            src.app.variants["next"].add("App Router")
            # _private folders have no URL; (.)intercepted ones repeat a page that exists elsewhere.
            if not any(f.startswith("_") or f.startswith("(.") for f in folders):
                path = "/" + "/".join(f for f in folders if not f.startswith("@") and not re.match(r"\(.*\)$", f))
                if stem == "page":
                    src.add("page", "", path, 0)
                elif ext in (".js", ".ts", ".tsx", ".jsx"):
                    src.route(exported_methods(src.text), path, 0)
    elif parts[0] == "pages" and ext in (".js", ".jsx", ".ts", ".tsx", ".mdx", ".md"):
        src.app.variants["next"].add("Pages Router")
        segments = parts[1:-1] + ([] if stem == "index" else [stem])
        if stem in ("_app", "_document", "_error", "404", "500", "_middleware"):
            return
        if ext in (".mdx", ".md") or _DEFAULT_EXPORT.search(src.text):
            path = "/" + "/".join(segments)
            if parts[1] == "api" or segments == ["api"]:
                src.route(handled_methods(src.text), path, 0)
            else:
                src.add("page", "", path, 0)
    next_actions(src)


_USE_SERVER = re.compile(r"^[ \t]*[\"']use server[\"']", re.M)
_ASYNC_EXPORT = re.compile(r"\bexport\s+(?:default\s+)?(?:async\s+function\b|const\s+\w+\s*(?::[^=\n]{0,200})?=\s*)")


def next_actions(src):
    """Server actions take POST requests from the browser but have no route of their own."""
    first = _USE_SERVER.search(src.text)
    if not first:
        return
    if not src.text[:first.start()].strip():
        for m in _ASYNC_EXPORT.finditer(src.text):
            src.add("action", "POST", None, m.start())
    else:
        for m in _USE_SERVER.finditer(src.text):
            src.add("action", "POST", None, m.start())


def parse_nuxt(src):
    sub = re.sub(r"^(?:src|app)/", "", src.sub)
    stem, ext = os.path.splitext(sub)
    if sub.startswith("pages/") and ext == ".vue":
        path = re.sub(r"(?:^|/)index$", "", stem[len("pages/"):])
        path = re.sub(r"(^|/)_(\w+)", r"\1[\2]", path)          # Nuxt 2: _id.vue
        path = re.sub(r"(?:^|/)\([^()/]*\)(?=/|$)", "", path)
        src.add("page", "", "/" + path, 0)
    elif sub.startswith(("server/api/", "server/routes/")) and ext in (".ts", ".js", ".mjs"):
        path = stem[len("server"):] if sub.startswith("server/api/") else stem[len("server/routes"):]
        m = re.search(r"\.(get|post|put|patch|delete|head|options)$", path)
        path = re.sub(r"/index$", "", path[:m.start()] if m else path) or "/"
        if "defineWebSocketHandler" in src.text:
            src.socket(0, path)
        else:
            src.route([m.group(1)] if m else handled_methods(src.text), path, 0)


def parse_sveltekit(src):
    if not src.sub.startswith("src/routes/"):
        return
    name = base(src.sub)
    folders = [f for f in parent(src.sub).split("/")[2:] if not re.match(r"\(.*\)$", f)]
    path = "/" + "/".join(folders)
    if re.match(r"\+page(?:@.*)?\.svelte$", name):
        src.add("page", "", path, 0)
    elif re.match(r"\+server\.[jt]s$", name):
        src.route(exported_methods(src.text), path, 0)
    elif re.match(r"\+page\.server\.[jt]s$", name):
        m = re.search(r"\bexport\s+const\s+actions\b", src.text)
        if m:
            src.route(["POST"], path, m.start())


# --- JS: Remix / React Router -------------------------------------------------------------------------

def remix_module(src, text, path, pos):
    """A route module with a component is a page. Without one it is an API (resource) route."""
    exports = r"\bexport\s+(?:async\s+)?(?:const|function|let)\s+%s\b|\bexport\s*\{[^{}]*\b%s\b"
    if _DEFAULT_EXPORT.search(text):
        if path != "/*":                                          # the site-wide 404 page
            src.add("page", "", path, pos)
    elif re.search(exports % ("loader", "loader"), text):
        src.route(["GET"], path, pos)
    if re.search(exports % ("action", "action"), text):
        src.route(["POST"], path, pos)


def remix_path(name):
    """Flat route file name to URL: users.$id_.edit -> /users/:id/edit, _auth.login -> /login.
    None for files that have no URL of their own (layouts, helpers beside a route file)."""
    name = name.replace("+/", ".")                                # remix-flat-routes: folder+/file
    folder, _, leaf = name.partition("/")
    if leaf:
        if leaf not in ("route", "index", "_index", "page"):
            return None
        name = folder
    segments = re.split(r"\.(?![^\[]*\])", name)
    if segments[-1] != "_index" and (segments[-1].startswith("_") or segments[-1] == "layout"):
        return None
    out = []
    for seg in segments:
        if seg.startswith("_") or seg in ("index", "route", ""):
            continue
        optional = re.match(r"\((.*)\)$", seg)
        seg = (optional.group(1) if optional else seg).rstrip("_")
        seg = re.sub(r"^\$$", "*", seg)
        seg = re.sub(r"\$(\w+)", r":\1", seg)
        out.append(re.sub(r"[\[\]]", "", seg))
    return "/" + "/".join(out)


_RR_IMPORT = re.compile(r"[\"'](?:react-router(?:-dom)?|@remix-run/\w+|@react-router/[\w-]+)[\"']")
_RR_CONFIG = re.compile(r"(?:(?<=\.\.\.)|(?<![\w.$]))(route|index|prefix)\s*(?=\()")
_RR_PATH = re.compile(r"(?<![\w$])path\s*:\s*(?=[\"'`])")
_RR_CHILDREN = re.compile(r"(?<![\w$])children\s*:\s*(?=\[)")


def parse_react_router(src):
    m = re.match(r"app/routes/(.+)\.(?:tsx|jsx|ts|js|mdx)$", src.sub)
    if m and "remix-flat" in src.app.variants:
        path = remix_path(m.group(1))
        if path is not None:
            remix_module(src, src.text, path, 0)
    elif "@react-router/dev/routes" in src.text:
        route_config(src)
    elif _RR_IMPORT.search(src.text) or "<Route" in src.text:
        jsx_routes(src)
        object_routes(src)


def route_config(src):
    """React Router 7 routes.ts: route("users/:id", "./user.tsx"). Module paths start at app/."""
    ranges, app_dir = Ranges(), (src.app.root + "/" if src.app.root else "") + "app/"
    for m in _RR_CONFIG.finditer(src.text):
        call = call_at(src.text, m.end())
        if not call or not call[0]:
            continue
        args, end = call
        here = ranges.at(m.start())
        if m.group(1) == "index":
            path, module = here or "/", literal(src.text, args[0])
        else:
            first = path_value(src.text, args[0]) or ""
            path, module = join(here, first) or "/", literal(src.text, args[1]) if len(args) > 1 else None
            ranges.add(m.start(), end, first)
        if m.group(1) != "prefix" and module:
            target = os.path.normpath(app_dir + module).replace("\\", "/")
            body = src.scan.repo.read(target) if target in src.scan.repo.file_set else None
            remix_module(src, strip_comments(body, "js") if body else "export default", path if path != "*" else "/*", m.start())


def jsx_routes(src):
    text, stack = src.text, []
    for m in re.finditer(r"<Route(?=[\s>/])|</Route\s*>", text):
        if m.group().startswith("</"):
            if stack:
                stack.pop()
            continue
        depth, end = 0, None
        for t in re.finditer(r"%s|%s|=>|[{}>]" % (_DQ, _SQ), text[m.end():m.end() + 8000]):
            if t.group() == "{":
                depth += 1
            elif t.group() == "}":
                depth -= 1
            elif t.group() == ">" and depth == 0:
                end = m.end() + t.start()
                break
        if end is None:
            continue
        attrs = text[m.end():end]
        found = re.search(r"(?<![\w$])path\s*=\s*\{?\s*[\"'`]([^\"'`]*)", attrs)
        prefix = stack[-1] if stack and len(stack) < 50 else ""
        path = join(prefix, found.group(1)) if found else prefix
        if found and found.group(1).startswith("/"):
            path = found.group(1)                                 # an absolute child path stands alone
        is_index = re.search(r"(?<![\w$])index(?![\w$])(?!\s*=\s*\{\s*false)", re.sub(r"\{.*?\}", "", attrs, flags=re.S))
        redirect = re.search(r"<(?:Navigate|Redirect)\b", attrs)
        if (found or is_index) and not redirect and (not found or found.group(1) not in ("*", "/*")):
            src.add("page", "", path or "/", m.start())
        if not attrs.rstrip().endswith("/"):
            stack.append(re.sub(r"/?\*$", "", path))


def object_routes(src):
    text = src.text
    if not re.search(r"\b(?:create(?:Browser|Hash|Memory|Static)Router|useRoutes|RouteObject)\b", text):
        return
    paths = [(m.start(), literal(text, (m.end(), min(len(text), m.end() + 2000))) or
              (_LITERAL.match(text, m.end()) and next(g for g in _LITERAL.match(text, m.end()).groups() if g is not None)))
             for m in _RR_PATH.finditer(text)]
    ranges = Ranges()
    for m in _RR_CHILDREN.finditer(text):
        end = close_of(text, m.end())
        if not end:
            continue
        for pos, value in reversed([p for p in paths if p[0] < m.start()]):
            depth, inside = 0, True
            for t in _TOKENS.finditer(text, pos, m.start()):
                depth += (t.group() in "([{") - (t.group() in ")]}")
                if depth < 0:
                    inside = False
                    break
            if inside and depth == 0:
                ranges.add(m.end(), end, value)
            break
    for pos, value in paths:
        if value not in (None, "*", "/*"):
            src.add("page", "", value if value.startswith("/") else join(ranges.at(pos), value), pos)
    for m in re.finditer(r"(?<![\w$])index\s*:\s*true\b", text):
        src.add("page", "", ranges.at(m.start()) or "/", m.start())


# --- JS: Express, Fastify, Koa, Hono ------------------------------------------------------------------

_JS_VERBS = "get|post|put|patch|delete|del|all|options|head"
_JS_CALL = re.compile(r"(?<![\w$])([\w$]+)(?:\s*\(\s*\))?\s*\.\s*(%s|ws|route|use|on|register|basePath|prefix)\s*(?=[(<])" % _JS_VERBS)
_JS_CHAIN = re.compile(r"\s*\.\s*([\w$]+)\s*(?=[(<])")
_JS_MAKE = re.compile(
    r"(?:new\s+(?:[\w$]+\.)?(?:Koa)?Router|new\s+(?:OpenAPI)?Hono|(?<![\w$.])(?:express\.)?Router|(?<![\w$.])express"
    r"|(?<![\w$.])[Ff]astify|new\s+Koa)\s*(?=[(<])")
_JS_ASSIGN = re.compile(r"(?<![\w$])([\w$]+)\s*(?::[^=\n;]{0,120})?=\s*(?:await\s+)?$")
_JS_NAME = re.compile(r"^(?:app|router|fastify|routes?|\w*(?:Router|Routes|App)|r)$")
_JS_WEAK_NAME = re.compile(r"^(?:api|server|web|instance|\w*(?:Api|Server))$")
_JS_HANDLER = re.compile(r"=>|\bfunction\b|[Hh]andler|[Cc]ontroller|\bschema\b")
_JS_RENDERS = re.compile(r"\.render\s*\(|\bsendFile\s*\([^)\n]{0,200}\.html|\b(?:c|ctx)\.html\s*\(")


def parse_js_router(src):
    text = src.text
    declared, absolute = {}, set()

    def declare(m):
        call = call_at(text, m.end())
        name = _JS_ASSIGN.search(text, max(0, m.start() - 200), m.start())
        prefix, end = "", None
        if call:
            args, end = call
            if args:
                inner = split_args(text, text.find("{", args[0][0]) + 1, args[0][1] - 1) if "{" in text[args[0][0]:args[0][1]] else []
                span = keyword(text, inner, "prefix")
                prefix = path_value(text, span) or "" if span else ""
            m2 = re.compile(r"\s*\.\s*basePath\s*\(\s*[\"'`]([^\"'`]*)").match(text, end)
            if m2:
                prefix = m2.group(1)
        if name:
            declared[name.group(1)] = prefix
            if re.match(r"express\s*$", m.group()):
                absolute.add(name.group(1))
        return end, (name.group(1) if name else "@%d" % m.start()), prefix

    made = [declare(m) for m in _JS_MAKE.finditer(text)]
    for m in re.finditer(r"(?<![\w$])([\w$]+)\s*\.\s*prefix\s*\(\s*[\"'`]([^\"'`]*)", text):
        if m.group(1) in declared:
            declared[m.group(1)] = m.group(2)

    def one_call(recv, prefix, known, verb, start, pos, chain_path):
        """Handle one .verb(...). Returns (end of call, path carried along a .route() chain)."""
        call = call_at(text, pos)
        if not call:
            return None, None
        args, end = call
        scope = "" if recv in absolute else "%s#%s" % (src.rel, recv)
        body = text[pos:end]

        def emit(methods, path):
            if path is not None:
                path = join(prefix, path) or "/"
            if re.search(r"\bwebsocket\s*:\s*true\b|\bupgradeWebSocket\s*\(", body):
                src.add("ws", "", path, start, scope)
            else:
                src.route(methods, path, start, scope, bool(_JS_RENDERS.search(body)))

        if re.fullmatch(_JS_VERBS, verb):
            if chain_path is not None:
                emit([verb], chain_path[0])
                return end, chain_path
            if len(args) < 2:
                return end, None
            first = literal(text, args[0])
            second = literal(text, args[1])
            if first is not None and not first.startswith(("/", "*")) and second and second.startswith("/"):
                first = second                                    # Koa: router.get('name', '/path', handler)
            head = text[args[0][0]:args[0][1]].strip()
            if first is not None:
                if first.startswith(("/", "*")) or (known and (first == "" or "/" in first or "${" in first)):
                    emit([verb], re.sub(r"\$\{[^}]*\}", "~", first))
            elif head.startswith("["):
                for p in literals(text, args[0]):
                    emit([verb], p)
            elif known and not head.startswith("{"):
                emit([verb], path_value(text, args[0]))
            return end, None
        if verb == "ws" and args and literal(text, args[0]) is not None:
            src.add("ws", "", join(prefix, literal(text, args[0])), start, scope)
        elif verb == "route" and args:
            if text[args[0][0]:args[0][1]].lstrip().startswith("{"):
                a, b = args[0]
                inner = split_args(text, text.index("{", a) + 1, text.rindex("}", a, b))
                url, method = keyword(text, inner, "url", "path"), keyword(text, inner, "method")
                if url:
                    emit(http_methods(text[method[0]:method[1]]) if method else [ANY], path_value(text, url))
            elif len(args) == 1:
                return end, (path_value(text, args[0]),)
            else:
                src.mount(literal(text, args[0]), start)
        elif verb == "on" and len(args) > 2:
            methods = [m for lit in literals(text, args[0]) for m in http_methods(lit)]
            if methods:
                emit(methods, path_value(text, args[1]))
        elif verb == "use" and args:
            src.mount(literal(text, args[0]), start)
        elif verb == "register" and len(args) > 1:
            m = re.compile(r"\bprefix\s*:\s*[\"'`]([^\"'`]*)").search(text, args[1][0], args[1][1])
            src.mount(m.group(1) if m else None, start)
        return end, None

    def follow(recv, prefix, known, end, chain_path):
        while end:
            m = _JS_CHAIN.match(text, end)
            if not m:
                return
            end, chain_path = one_call(recv, prefix, known, m.group(1), m.start(1), m.end(), chain_path)

    for end, name, prefix in made:
        follow(name, prefix, True, end, None)
    for m in _JS_CALL.finditer(text):
        recv, verb = m.groups()
        known = recv in declared
        if not known:
            if not (_JS_NAME.match(recv) or _JS_WEAK_NAME.match(recv)):
                continue
            # Calls such as `await api.get('/users', {...})` are HTTP clients, not routes.
            if re.search(r"(?:\bawait|\breturn|[=(,?:]|=>)\s*(?:this\.)?$", text[max(0, m.start() - 40):m.start()]):
                continue
            if _JS_WEAK_NAME.match(recv):
                call = call_at(text, m.end())
                if not call or not _JS_HANDLER.search(text, m.end(), call[1]):
                    continue
        prefix = declared.get(recv, "")
        end, chain_path = one_call(recv, prefix, known, verb, m.start(), m.end(), None)
        follow(recv, prefix, known, end, chain_path)
    for m in re.finditer(r"(?<![\w$])createRoute\s*(?=\()", text):   # @hono/zod-openapi
        call = call_at(text, m.end())
        if call and call[0] and text[call[0][0][0]:call[0][0][1]].lstrip().startswith("{"):
            a, b = call[0][0]
            inner = split_args(text, text.index("{", a) + 1, text.rindex("}", a, b))
            url, method = keyword(text, inner, "path"), keyword(text, inner, "method")
            if url and method:
                src.route(http_methods(text[method[0]:method[1]]), path_value(text, url), m.start(), src.rel)


# --- JS: NestJS ---------------------------------------------------------------------------------------

_NEST = re.compile(r"@(Controller|Get|Post|Put|Patch|Delete|All|Head|Options)\s*(?=\()")


def parse_nest(src):
    if "@nestjs/" not in src.text:
        return
    text, prefixes = src.text, None
    for m in _NEST.finditer(text):
        call = call_at(text, m.end())
        if not call:
            continue
        args, end = call
        name = m.group(1)
        if name == "Controller":
            prefixes = [""]
            if args:
                a, b = args[0]
                if text[a:b].lstrip().startswith("{"):
                    inner = split_args(text, text.index("{", a) + 1, text.rindex("}", a, b))
                    path, version = keyword(text, inner, "path"), keyword(text, inner, "version")
                    prefixes = (literals(text, path) if path else []) or ["" if not path else "~"]
                    if version:
                        prefixes = [join("/v" + "-".join(literals(text, version)), p) for p in prefixes]
                else:
                    prefixes = literals(text, args[0]) or ["~"]
        elif prefixes is not None:
            paths = (literals(text, args[0]) or [None]) if args else [""]
            page = bool(re.match(r"(?:\s*@\w+\([^()]*\))*\s*@Render\(", text[end:end + 1000]))
            for prefix in prefixes:
                for path in paths:
                    full = None if path is None else join("/" + prefix.strip("/"), path)
                    src.route([name], full, m.start(), page=page)


# --- Python -------------------------------------------------------------------------------------------

_PY_NEXT_BLOCK = re.compile(r"^[ \t]*@|^\S", re.M)
_PY_DEF = re.compile(r"^[ \t]*(?:async[ \t]+def|def|class)[ \t]+(\w+)", re.M)
_PY_HTML = re.compile(r"\brender_template(?:_string)?\s*\(|TemplateResponse\s*\(|\bHTMLResponse\b|\brender\s*\(\s*(?:self\.)?request\b|\brender_to_string\s*\(")


def py_function_after(text, pos):
    """(name, body) of the function or class a decorator belongs to."""
    m = _PY_DEF.search(text, pos)
    if not m:
        return "", ""
    after = _PY_NEXT_BLOCK.search(text, text.find("\n", m.end()) + 1 or len(text))
    return m.group(1), text[pos:after.start() if after else len(text)]


def py_prefixes(text, maker, *names):
    """Router variables and the prefix each was created with."""
    out = {}
    for m in re.finditer(r"^[ \t]*(\w+)\s*(?::[^=\n]{0,80})?=\s*(?:\w+\.)?(?:%s)\s*(?=\()" % maker, text, re.M):
        call = call_at(text, m.end())
        span = keyword(text, call[0], *names) if call else None
        out[m.group(1)] = (path_value(text, span) or "~") if span else ""
    return out


def parse_fastapi(src):
    text = src.text
    prefixes = py_prefixes(text, r"APIRouter|FastAPI|\w*Router", "prefix")
    for m in re.finditer(r"@([\w.]+)\.(get|post|put|patch|delete|head|options|trace|api_route|websocket|websocket_route)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call:
            continue
        args = call[0]
        recv, verb = m.groups()
        span = keyword(text, args, "path") or (args[0] if args else None)
        path = path_value(text, span) if span else ""
        if path is not None:
            path = join(prefixes.get(recv, ""), path) or "/"
        scope = "%s#%s" % (src.rel, recv)
        if verb.startswith("websocket"):
            src.add("ws", "", path, m.start(), scope)
            continue
        methods = keyword(text, args, "methods")
        verbs = [verb] if verb != "api_route" else http_methods(text[methods[0]:methods[1]]) if methods else ["GET"]
        page = bool(_PY_HTML.search(py_function_after(text, m.start())[1]))
        src.route(verbs, path, m.start(), scope, page)
    for m in re.finditer(r"\b(\w+)\.(add_api_route|add_api_websocket_route|include_router|mount)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        args, kind = call[0], m.group(2)
        if kind in ("include_router", "mount"):
            span = keyword(text, args, "prefix") if kind == "include_router" else args[0]
            src.mount(path_value(text, span) if span else None, m.start())
        else:
            path = path_value(text, keyword(text, args, "path") or args[0])
            path = path if path is None else join(prefixes.get(m.group(1), ""), path)
            methods = keyword(text, args, "methods")
            if "websocket" in kind:
                src.add("ws", "", path, m.start(), src.rel)
            else:
                src.route(http_methods(text[methods[0]:methods[1]]) if methods else ["GET"], path, m.start(),
                          "%s#%s" % (src.rel, m.group(1)))


def parse_starlette(src):
    text, ranges = src.text, Ranges()
    for m in re.finditer(r"(?<![\w.])(?:routing\.)?(Route|WebSocketRoute|Mount)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        args, end = call
        path = path_value(text, keyword(text, args, "path") or args[0])
        if m.group(1) == "Mount":
            ranges.add(m.start(), end, path or "")
            src.mount(path, m.start())
            continue
        full = None if path is None else join(ranges.at(m.start()), path)
        if m.group(1) == "WebSocketRoute":
            src.add("ws", "", full, m.start(), src.rel)
        else:
            methods = keyword(text, args, "methods")
            src.route(http_methods(text[methods[0]:methods[1]]) if methods else ["GET"], full, m.start(), src.rel)


def flask_class_methods(src, name):
    info = src.scan.py_index(src.app).find(name, src.rel)
    return [m.upper() for m in info.methods if m.upper() in METHODS] if info else []


def parse_flask(src):
    text = src.text
    prefixes = py_prefixes(text, r"Blueprint|APIBlueprint|Namespace|Blueprint\w*", "url_prefix", "path")
    for m in re.finditer(r"@([\w.]+)\.(route|get|post|put|patch|delete)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        args, (recv, verb) = call[0], m.groups()
        first = keyword(text, args, "rule") or args[0]
        path = path_value(text, first)
        if path is not None:
            path = join(prefixes.get(recv, ""), path) or "/"
        scope = "%s#%s" % (src.rel, recv)
        if re.search(r"(?:^|\.)(?:sock|sockets|websocket)$", recv):
            src.add("ws", "", path, m.start(), scope)
            continue
        methods = keyword(text, args, "methods")
        name, body = py_function_after(text, m.start())
        if verb != "route":
            verbs = [verb]
        elif methods:
            verbs = http_methods(text[methods[0]:methods[1]]) or [ANY]
        elif re.search(r"^[ \t]*class[ \t]", body, re.M):         # flask-restx / flask-smorest resource
            verbs = flask_class_methods(src, name) or [ANY]
        else:
            verbs = ["GET"]
        src.route(verbs, path, m.start(), scope, bool(_PY_HTML.search(body)))
    for m in re.finditer(r"\b(\w+)\.(add_url_rule|add_resource|register_blueprint|add_namespace)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        args, kind = call[0], m.group(2)
        scope = "%s#%s" % (src.rel, m.group(1))
        if kind == "add_url_rule":
            path = path_value(text, keyword(text, args, "rule") or args[0])
            path = path if path is None else join(prefixes.get(m.group(1), ""), path)
            methods = keyword(text, args, "methods")
            view = re.search(r"(\w+)\.as_view", text[m.end():call[1]])
            verbs = http_methods(text[methods[0]:methods[1]]) if methods else flask_class_methods(src, view.group(1)) if view else []
            src.route(verbs or ["GET"], path, m.start(), scope)
        elif kind == "add_resource":
            name = text[args[0][0]:args[0][1]].strip().split(".")[-1]
            for span in args[1:]:
                if literal(text, span) is not None:
                    src.route(flask_class_methods(src, name) or [ANY], literal(text, span), span[0], scope)
        else:
            span = keyword(text, args, "url_prefix", "path")
            src.mount(path_value(text, span) if span else None, m.start())


class PyInfo:
    __slots__ = ("file", "bases", "methods", "body", "decorators")

    def __init__(self, file, bases, methods, body, decorators):
        self.file, self.bases, self.methods, self.body, self.decorators = file, bases, methods, body, decorators


class PyIndex:
    """Top-level views of an app, so a Django urls.py entry can be matched to the view it points at."""

    def __init__(self, scan, app):
        self.items = defaultdict(list)
        self.url_files = {}                 # rel -> text
        for rel, owner in scan.owners.items():
            if owner is not app or not rel.endswith(".py"):
                continue
            raw = scan.repo.read(rel)
            if raw is None:
                continue
            text = strip_comments(raw, "python")
            if "urlpatterns" in text:
                self.url_files[rel] = text
            starts = [m for m in re.finditer(r"^(?:async def|def|class)[ \t]+(\w+)[ \t]*(\([^()]*\))?", text, re.M)]
            for m in starts:
                stop = re.compile(r"^[^\s)\]}#]", re.M).search(text, text.find("\n", m.end()) + 1 or len(text))
                body = text[m.start():stop.start() if stop else len(text)]
                above = text[max(0, m.start() - 1500):m.start()].rsplit("\n\n", 1)[-1]
                is_class = m.group().startswith("class")
                self.items[m.group(1)].append(PyInfo(
                    rel, re.findall(r"\w+", m.group(2) or "") if is_class else None,
                    set(re.findall(r"^[ \t]+(?:async[ \t]+)?def[ \t]+(\w+)", body, re.M)) if is_class else set(),
                    body, above[above.find("@"):] if "@" in above else ""))

    def find(self, name, near):
        options = self.items.get(name)
        if not options:
            return None
        return max(options, key=lambda i: len(os.path.commonprefix([i.file, near])))

    def bases(self, info, depth=0):
        """All base class names, following the app's own classes."""
        out = set(info.bases or ())
        if depth < 5:
            for name in list(out):
                up = self.find(name, info.file)
                if up and up is not info and up.bases is not None:
                    out |= self.bases(up, depth + 1)
        return out

    def all_methods(self, info, depth=0):
        out = set(info.methods)
        if depth < 5:
            for name in info.bases or ():
                up = self.find(name, info.file)
                if up and up is not info:
                    out |= self.all_methods(up, depth + 1)
        return out


_DRF_GENERIC = (("RetrieveUpdateDestroyAPIView", "GET PUT PATCH DELETE"), ("RetrieveDestroyAPIView", "GET DELETE"),
                ("RetrieveUpdateAPIView", "GET PUT PATCH"), ("ListCreateAPIView", "GET POST"), ("ListAPIView", "GET"),
                ("RetrieveAPIView", "GET"), ("CreateAPIView", "POST"), ("UpdateAPIView", "PUT PATCH"),
                ("DestroyAPIView", "DELETE"), ("ObtainAuthToken", "POST"), ("TokenObtainPairView", "POST"),
                ("TokenRefreshView", "POST"), ("TokenVerifyView", "POST"))
_DRF_MIXINS = {"ListModelMixin": ("list",), "CreateModelMixin": ("create",), "RetrieveModelMixin": ("retrieve",),
               "UpdateModelMixin": ("update", "partial_update"), "DestroyModelMixin": ("destroy",),
               "ReadOnlyModelViewSet": ("list", "retrieve"),
               "ModelViewSet": ("list", "create", "retrieve", "update", "partial_update", "destroy")}
_DRF_ACTIONS = {"list": ("GET", ""), "create": ("POST", ""), "retrieve": ("GET", "/{pk}"), "update": ("PUT", "/{pk}"),
                "partial_update": ("PATCH", "/{pk}"), "destroy": ("DELETE", "/{pk}")}
_DJANGO_PAGES = {"TemplateView", "ListView", "DetailView", "ArchiveIndexView", "YearArchiveView", "LogoutView",
                 "PasswordResetDoneView", "PasswordResetCompleteView", "PasswordChangeDoneView"}
_DJANGO_FORMS = {"CreateView", "UpdateView", "DeleteView", "FormView", "LoginView", "PasswordResetView",
                 "PasswordResetConfirmView", "PasswordChangeView"}


def regex_path(value):
    """Turn a re_path() pattern into a plain path with {} for each group."""
    value = re.sub(r"^\^|\$$|\\Z$", "", value)
    for _ in range(6):
        value, count = re.subn(r"\([^()]*\)[?*+]?", "{}", value)
        if not count:
            break
    return value.replace("\\", "")


def django_view(src, index, name, path, pos, scope):
    """Report one URL entry according to the view behind it."""
    info = index.find(name, src.rel)
    if info is None or info.bases is not None:
        bases = {name} if info is None else index.bases(info) | {name}
        own = {m.upper() for m in index.all_methods(info)} if info else set()
        for generic, verbs in _DRF_GENERIC:
            if generic in bases:
                return src.route(sorted(set(verbs.split()) | (own & set(METHODS))), path, pos, scope)
        verbs = [m for m in METHODS if m in own]
        if bases & _DJANGO_FORMS:
            return src.route(["GET", "POST"], path, pos, scope, page=True)
        if bases & _DJANGO_PAGES or (info and re.search(r"\btemplate_name\s*=", info.body)
                                     and not any("API" in b or "ViewSet" in b for b in bases)):
            return src.route(["GET"] + [v for v in verbs if v != "GET"], path, pos, scope, page=True)
        if "RedirectView" in bases:
            return None
        return src.route(verbs, path, pos, scope, bool(info and _PY_HTML.search(info.body)))
    api = re.search(r"@api_view\s*\(([^()]*)\)", info.decorators)
    if api or "@api_view" in info.decorators:
        return src.route(http_methods(api.group(1)) if api and api.group(1).strip() else ["GET"], path, pos, scope)
    stated = re.search(r"@require_http_methods\s*\(([^()]*)\)", info.decorators)
    # Otherwise trust any decorator that names methods, such as @cors("GET", "POST").
    verbs = http_methods(stated.group(1)) if stated else re.findall(r"[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", info.decorators)
    if "@require_POST" in info.decorators:
        verbs = ["POST"]
    elif re.search(r"@require_(?:GET|safe)\b", info.decorators):
        verbs = ["GET"]
    page = bool(_PY_HTML.search(info.body))
    if not verbs and "POST" in handled_methods(info.body):
        verbs = ["GET", "POST"] if page else ["POST"]
    return src.route(verbs, path, pos, scope, page)


def django_prefix(src, index, rel, seen=()):
    """Full prefix of an included urls file, or None when nothing in the repo includes it."""
    module = re.sub(r"(?:/__init__)?\.py$", "", rel).replace("/", ".")
    for other, text in index.url_files.items():
        if other == rel or other in seen:
            continue
        for m in re.finditer(r"\b(path|re_path|url)\s*(?=\()", text):
            call = call_at(text, m.end())
            if not call or len(call[0]) < 2:
                continue
            target = re.match(r"\s*include\s*\(\s*\(?\s*[\"']([\w.]+)[\"']", text[call[0][1][0]:call[0][1][1]])
            if target and (module == target.group(1) or module.endswith("." + target.group(1))):
                value = path_value(text, call[0][0]) or ""
                value = value if m.group(1) == "path" else regex_path(value)
                return join(django_prefix(src, index, other, seen + (rel,)) or "", value)
    return None


def parse_django(src):
    text = src.text
    index = src.scan.py_index(src.app)
    has_urls = "urlpatterns" in text or ".as_asgi" in text
    has_router = re.search(r"\w*Router\s*\(|\brouter\b", text) and ".register" in text
    if not has_urls and not has_router:
        return
    prefix = django_prefix(src, index, src.rel) if has_urls else None
    scope, prefix = ("" if prefix is not None else src.rel), prefix or ""
    ranges, router_prefix = Ranges(), {}
    for m in re.finditer(r"(?<![\w.])(path|re_path|url)\s*(?=\()", text) if has_urls else ():
        call = call_at(text, m.end())
        if not call or len(call[0]) < 2:
            continue
        args, end = call
        value = path_value(text, args[0])
        if value is not None and m.group(1) != "path":
            value = regex_path(value)
        full = None if value is None else join(join(prefix, ranges.at(m.start())), value) or "/"
        view = text[args[1][0]:args[1][1]].strip()
        if view.startswith("include"):
            router = re.match(r"include\s*\(\s*\(?\s*(\w+)\.urls\b", view)
            module = re.match(r"include\s*\(\s*\(?\s*[\"']([\w.]+)", view)
            if router:
                router_prefix[router.group(1)] = full or ""
            elif module:
                tail = module.group(1).replace(".", "/")
                if any(f in (tail + ".py", tail + "/__init__.py") or f.endswith(("/" + tail + ".py", "/" + tail + "/__init__.py"))
                       for f in index.url_files):
                    src.mount(full, m.start())
                else:
                    src.library_routes(m.start())
            else:
                ranges.add(m.start(), end, value or "")
        elif re.match(r"\w+\.site\.urls|admin\.site", view):
            src.mount(full, m.start())
            src.library_routes(m.start())
        elif ".as_asgi" in view:
            src.add("ws", "", full, m.start(), scope)
        elif re.match(r"[\w.]+\.urls\b", view):
            router_prefix[view.split(".")[-2]] = full or ""
        else:
            view = re.sub(r"^(?:[a-z_]+\s*\(\s*)+(?=[\w.])", "", view)     # csrf_exempt(login_required(view))
            name = re.match(r"([\w.]+?)(?:\.as_view\b|[^\w.]|$)", view)
            if re.search(r"\.as_view\s*\(\s*(?:actions\s*=\s*)?\{", view):
                verbs = re.findall(r"[\"'](get|post|put|patch|delete)[\"']\s*:", view)
                src.route(verbs, full, m.start(), scope)
            elif name:
                django_view(src, index, name.group(1).split(".")[-1], full, m.start(), scope)
    if has_router:
        for m in re.finditer(r"\b(\w+)\.register\s*(?=\()", text):
            call = call_at(text, m.end())
            if not call or len(call[0]) < 2 or path_value(text, call[0][0]) is None:
                continue
            args = call[0]
            path = join(router_prefix.get(m.group(1), ""), regex_path(path_value(text, args[0]))) or "/"
            name = text[args[1][0]:args[1][1]].strip().split(".")[-1]
            drf_viewset(src, index, name, path, m.start(), "%s#%s" % (src.rel, m.group(1)))


def drf_viewset(src, index, name, path, pos, scope):
    info = index.find(name, src.rel)
    if not info:
        src.route([ANY], path, pos, scope)
        return src.route([ANY], path + "/{pk}", pos, scope)
    bases, own = index.bases(info), index.all_methods(info)
    actions = {a for b in bases for a in _DRF_MIXINS.get(b, ())} | (own & set(_DRF_ACTIONS))
    allowed = re.search(r"\bhttp_method_names\s*=\s*[\[(]([^\])]*)", info.body)
    allowed = set(http_methods(allowed.group(1))) if allowed else set(METHODS)
    for action in sorted(actions):
        method, tail = _DRF_ACTIONS[action]
        if method in allowed:
            src.route([method], path + tail, pos, scope)
    for m in re.finditer(r"@action\s*(?=\()", info.body):
        call = call_at(info.body, m.end())
        if not call:
            continue
        methods, detail = keyword(info.body, call[0], "methods"), keyword(info.body, call[0], "detail")
        url = keyword(info.body, call[0], "url_path")
        tail = (literal(info.body, url) if url else None) or py_function_after(info.body, m.start())[0]
        is_detail = detail and "True" in info.body[detail[0]:detail[1]]
        src.route(http_methods(info.body[methods[0]:methods[1]]) if methods else ["GET"],
                  path + ("/{pk}/" if is_detail else "/") + regex_path(tail), pos, scope)
    return None


# --- Go -----------------------------------------------------------------------------------------------

_GO_CLIENT = re.compile(r"(?i)^(?:http|\w*client|resty|req|request|cache|redis|store|header|headers|params|q|query)$")


def go_groups(src, name):
    """Prefix of each group variable (v1 := r.Group("/v1")) and each r.Route("/x", func...) body."""
    text, prefixes, ranges = src.text, {}, Ranges()
    for m in re.finditer(r"\b(\w+)\s*:?=\s*(\w+)\.%s\s*(?=\()" % name, text):
        call = call_at(text, m.end())
        if call and call[0]:
            prefixes[m.group(1)] = join(prefixes.get(m.group(2), ""), path_value(text, call[0][0]) or "~")
            src.mount(prefixes[m.group(1)], m.start())
    for m in re.finditer(r"\.(?:Route|Group|Mount)\s*(?=\(\s*\")", text):
        call = call_at(text, m.end())
        if call and call[0]:
            path = path_value(text, call[0][0])
            if "func" in text[m.end():call[1]]:
                ranges.add(m.start(), call[1], path or "")
            src.mount(path, m.start())
    return prefixes, ranges


def go_routes(src, pattern, all_name):
    text = src.text
    prefixes, ranges = go_groups(src, "Group")
    for m in re.finditer(pattern, text):
        call = call_at(text, m.end())
        if not call or len(call[0]) < 2:
            continue
        recv, verb = m.group(1), m.group(2)
        args, at = call[0], 0
        if recv and _GO_CLIENT.match(recv):
            continue
        if not recv and ".With(" not in text[text.rfind("\n", 0, m.start()) + 1:m.start() + 1]:
            continue
        if verb in ("Handle", "Match", "Add", "Method", "MethodFunc"):
            verbs, at = http_methods(re.sub(r"\bMethod(?=[A-Z])", " ", text[args[0][0]:args[0][1]])), 1
            if not verbs or len(args) < 3:
                continue
        else:
            verbs = [ANY] if verb == all_name else [verb]
        path = path_value(text, args[at])
        if path is not None and path and path[0] not in "/~*:":
            continue
        if path is None and verb not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            continue
        if path is not None:
            path = join(join(prefixes.get(recv, ""), ranges.at(m.start())), path) or "/"
        page = bool(re.search(r"\.(?:HTML|Render)\(", text[m.end():call[1]]))
        if "websocket.New" in text[m.end():call[1]]:
            src.add("ws", "", path, m.start(), src.rel)
        else:
            src.route(verbs, path, m.start(), "%s#%s" % (src.rel, recv), page)


def parse_go_upper(src):      # Gin, Echo: r.GET("/x", h)
    go_routes(src, r"(?:\b(\w+)|\))\s*\.\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Handle|Match|Add)\s*(?=\()", "Any")


def parse_go_title(src):      # Fiber, Chi: r.Get("/x", h)
    go_routes(src, r"(?:\b(\w+)|\))\s*\.\s*(Get|Post|Put|Patch|Delete|Head|Options|All|Add|Method|MethodFunc)\s*(?=\()", "All")


def parse_go_std(src):        # net/http and gorilla/mux
    text, prefixes = src.text, {}
    for m in re.finditer(r"\b(\w+)\s*:?=\s*(\w+)\.PathPrefix\(\s*\"([^\"]*)\"\)\.Subrouter\(", text):
        prefixes[m.group(1)] = join(prefixes.get(m.group(2), ""), m.group(3))
        src.mount(prefixes[m.group(1)], m.start())
    _, ranges = go_groups(src, "Group")
    for m in re.finditer(r"\b(\w+)\s*\.\s*(?:HandleFunc|Handle)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or len(call[0]) != 2:
            continue
        args, end = call
        value = path_value(text, args[0])
        found = re.match(r"(?:([A-Z]+)\s+)?[^/\s~]*([/~].*)$", value or "", re.S)
        if value is not None and not found:
            continue
        if "http.FileServer" in text[args[1][0]:args[1][1]]:
            continue
        verbs = [found.group(1)] if found and found.group(1) else []
        chained = re.compile(r"(?:\s*\.\s*(?!Methods\b)\w+\([^()\n]*\))*\s*\.\s*Methods\(([^()]*)\)").match(text, end)
        if chained:
            verbs = http_methods(re.sub(r"\bMethod(?=[A-Z])", " ", chained.group(1)))
        path = None if not found else join(join(prefixes.get(m.group(1), ""), ranges.at(m.start())), found.group(2))
        src.route(verbs, path, m.start(), "" if m.group(1) == "http" else "%s#%s" % (src.rel, m.group(1)))


# --- Java / Kotlin: Spring Boot -----------------------------------------------------------------------

_SPRING = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\b")
_JVM_CLASS = re.compile(r"(?<![\w.:])(?:class|interface|object|record)\s+(\w+)")
_JVM_SKIP = re.compile(r"\s*(?:@[\w.:]+|(?:public|private|protected|internal|abstract|final|open|static|sealed|data)\b)")


def jvm_targets_class(text, pos):
    """True when the annotation ending at pos sits on a class and not on a method."""
    while True:
        m = _JVM_SKIP.match(text, pos)
        if not m:
            return bool(_JVM_CLASS.match(text, skip_ws(text, pos)))
        pos = m.end()
        if m.group().lstrip().startswith("@") and text[pos:pos + 1] == "(":
            pos = close_of(text, pos) or len(text)


def parse_spring(src):
    text = src.text
    if "Mapping" in text:
        classes = []
        for m in _JVM_CLASS.finditer(text):
            start = max(text.rfind(";", 0, m.start()), text.rfind("\n}", 0, m.start()), 0)
            head = text[start:m.start()]
            if re.search(r"@(?:RestController|Controller|RequestMapping|FeignClient|HttpExchange)\b", head) or not classes:
                classes.append((m.start(), head, m.group(1)))
        prefixes = {}
        for m in _SPRING.finditer(text):
            call = call_at(text, m.end()) if text[skip_ws(text, m.end()):][:1] == "(" else None
            args, end = call or ([], m.end())
            span = keyword(text, args, "value", "path") or next(
                (a for a in args if not re.match(r"\s*\w+\s*=", text[a[0]:a[1]])), None)
            paths = [""] if span is None else (literals(text, span) or [None])
            if jvm_targets_class(text, end):
                following = next((c for c in classes if c[0] > m.start()), None)
                if following:
                    prefixes[following[0]] = paths
                continue
            owner = next((c for c in reversed(classes) if c[0] < m.start()), (0, "", ""))
            if re.search(r"@(?:FeignClient|HttpExchange)\b", owner[1]):
                continue                                          # an outgoing HTTP client
            method = keyword(text, args, "method")
            verbs = [m.group(1)] if m.group(1) != "Request" else http_methods(text[method[0]:method[1]]) if method else [ANY]
            signature = text[end:end + 400].split("{", 1)[0]
            page = "@Controller" in owner[1] and not re.search(r"ResponseEntity|@ResponseBody", owner[1] + signature)
            for prefix in prefixes.get(owner[0], [""]):
                for path in paths:
                    full = None if path is None else join(join("", prefix) if prefix is not None else "~", path) or "/"
                    src.route(verbs, full, m.start(), page=page)
    if "RouterFunction" in text or "router {" in text:
        for m in re.finditer(r"(?<![\w@])(GET|POST|PUT|PATCH|DELETE)\s*\(\s*\"(/[^\"]*)\"", text):
            src.route([m.group(1)], m.group(2), m.start(), src.rel)
    for m in re.finditer(r"@(?:MessageMapping|ServerEndpoint)\s*\(|\.addEndpoint\s*\(|\.addHandler\s*\((?=[^()]*(?:\([^()]*\))?[^()]*\")", text):
        src.socket(m.start())


# --- C#: ASP.NET Core ---------------------------------------------------------------------------------

_CS_CLASS = re.compile(r"\bclass\s+(\w+)\s*(?:\([^)]*\)\s*)?(?:<[^>\n]*>\s*)?:\s*([\w<>., ]+)")
_CS_ACTION = re.compile(r"^[ \t]*(?:\[[^\n]*\][ \t]*)?public\s+(?:(?:async|virtual|override|new)\s+)*(?!class\b|static\b|record\b|const\b|readonly\b)[\w.]+(?:<[^\n()=]*>)?(?:\[\])?\??\s+(\w+)\s*(?=\()", re.M)


def attributes_before(text, pos):
    """The [Attribute] blocks directly above a C# member."""
    out, line_start = [], text.rfind("\n", 0, pos) + 1
    inline = text[line_start:pos]
    if "[" in inline:
        out.append(inline)
    for line in reversed(text[max(0, line_start - 4000):line_start].split("\n")):
        s = line.strip()
        if s and not (s.startswith("[") or s.endswith("]") or (out and s.endswith(","))):
            break
        if s:
            out.append(s)
    return "\n".join(reversed(out))


def cs_attr(attrs, name):
    """[(attribute name, first string or None, has non-literal argument)] for matching attributes."""
    found = []
    for m in re.finditer(r"(?:(?<=\[)|(?<=,)|(?<=, ))\s*(%s)(?:Attribute)?\b" % name, attrs):
        call = call_at(attrs, m.end())
        value = None
        if call and call[0] and not re.match(r"\s*\w+\s*=", attrs[call[0][0][0]:call[0][0][1]]):
            value = path_value(attrs, call[0][0]) or "~"
        found.append((m.group(1), value, m))
    return found


def parse_aspnet(src):
    text, ext = src.text, ext_of(src.rel)
    if ext in (".cshtml", ".razor"):
        for m in re.finditer(r"^[ \t]*@page\b[ \t]*(?:\"([^\"]*)\")?", text, re.M):
            src.app.variants["aspnet"].add("Razor Pages" if ext == ".cshtml" else "Blazor")
            path = m.group(1) or ""
            if ext == ".cshtml" and not path.startswith("/"):
                folder = re.sub(r"^.*?(?:^|/)Pages/", "", os.path.splitext(src.sub)[0])
                path = join("/" + re.sub(r"(?:^|/)Index$", "", folder), path)
            src.add("page", "", path or "/", m.start())
        return
    for m in _CS_CLASS.finditer(text):
        name, bases = m.groups()
        attrs = attributes_before(text, m.start())
        if not (re.search(r"Controller\b", bases) or (name.endswith("Controller") and "[ApiController" in attrs)):
            continue
        brace = text.find("{", m.end())
        end = close_of(text, brace) if brace >= 0 else None
        if not end:
            continue
        src.app.variants["aspnet"].add("Controllers")
        short = re.sub(r"Controller$", "", name)
        area = re.search(r"\[Area\(\s*\"(\w+)\"", attrs)
        class_routes = [r[1] or "" for r in cs_attr(attrs, "Route")]
        is_api = "[ApiController" in attrs or bool(re.search(r"\bControllerBase\b|ApiController", bases))
        for a in _CS_ACTION.finditer(text, brace, end):
            action = a.group(1)
            above = attributes_before(text, a.start(1))
            if action == name or re.search(r"\bNonAction\b", above):
                continue
            verbs = cs_attr(above, r"Http(?:Get|Post|Put|Patch|Delete|Head|Options)|AcceptVerbs")
            own = [r[1] or "" for r in cs_attr(above, "Route")]
            args_end = close_of(text, a.end()) or a.end()
            body_at = skip_ws(text, args_end)
            body = text[body_at:close_of(text, body_at) or body_at] if text[body_at:body_at + 1] == "{" else text[body_at:body_at + 400].split(";")[0]
            page = not is_api and bool(re.search(r"\b(?:Partial)?View\s*\(", body))
            if not verbs and not own and is_api:
                continue
            entries = []
            for verb, value, _ in verbs:
                methods = http_methods(verb.replace("Http", " ")) if verb != "AcceptVerbs" else http_methods(above)
                entries.append((methods, [value] if value and verb != "AcceptVerbs" else own or [""]))
            if not entries:
                entries = [(["GET"] if page else [ANY], own or [""])]
            for methods, tails in entries:
                for tail in tails:
                    for prefix in class_routes or [None]:
                        if tail.startswith(("/", "~/")):
                            full = tail.lstrip("~")
                        elif prefix is None and not tail:
                            full = "/%s/%s" % (short, action)     # conventional MVC routing
                            full = "/" + area.group(1) + full if area else full
                        else:
                            full = join(join("", prefix or ""), tail)
                        full = full.replace("[controller]", short).replace("[action]", action)
                        full = full.replace("[area]", area.group(1) if area else "")
                        # Versioned controllers share a template, so keep each file's routes apart.
                        src.route(methods, full or "/", a.start(1), src.rel if "apiVersion" in full else "", page)
    prefixes = {}
    for m in re.finditer(r"\b(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\s*(?=\()", text):
        call = call_at(text, m.end())
        if call and call[0]:
            prefixes[m.group(1)] = join(prefixes.get(m.group(2), ""), path_value(text, call[0][0]) or "~")
            src.mount(prefixes[m.group(1)], m.start())
    for m in re.finditer(r"(?:\b(\w+)|\))\s*\.\s*(MapGet|MapPost|MapPut|MapPatch|MapDelete|MapMethods|MapHub|Map)\s*(?=[(<])", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        recv, verb = m.groups()
        path = path_value(text, call[0][0])
        if path is not None:
            path = join(prefixes.get(recv, ""), path) or "/"
        if verb == "MapHub":
            src.add("ws", "", path, m.start(), src.rel)
            continue
        if len(call[0]) < 2 or (verb == "Map" and literal(text, call[0][0]) is None):
            continue
        src.app.variants["aspnet"].add("Minimal APIs")
        methods = [verb[3:]] if verb not in ("Map", "MapMethods") else []
        if verb == "MapMethods":
            methods = http_methods(text[call[0][1][0]:call[0][1][1]])
        src.route(methods, path, m.start(), "%s#%s" % (src.rel, recv))


# --- Ruby on Rails ------------------------------------------------------------------------------------

_RAILS_ACTIONS = {"index": ("GET", ""), "create": ("POST", ""), "new": ("GET", "/new"), "show": ("GET", "/:id"),
                  "edit": ("GET", "/:id/edit"), "update": ("PATCH", "/:id"), "destroy": ("DELETE", "/:id")}


def ruby_names(value):
    return re.findall(r"\w+", re.sub(r"%[iIwW]", "", value))


def ruby_option(stmt, name):
    m = re.search(r"(?<![\w:]):?%s(?::|\s*=>)\s*(%%[iIwW]\[[^\]]*\]|\[[^\]]*\]|[\"'][^\"']*[\"']|:?\w+)" % name, stmt)
    return m.group(1) if m else None


def parse_rails(src):
    if not re.search(r"(?:^|/)config/routes(?:\.rb$|/.+\.rb$)", src.rel):
        return
    config = (src.app.root + "/" if src.app.root else "") + "config/application.rb"
    text = src.scan.repo.read(config) if config in src.scan.repo.file_set else None
    api_only = bool(text and re.search(r"^[ \t]*config\.api_only\s*=\s*true", text, re.M))
    stack = []                                                    # (prefix, is_api, member prefix, collection prefix)
    pos, buffer, start = 0, "", 0
    for line in src.text.split("\n"):
        if not buffer:
            start = pos
        pos += len(line) + 1
        buffer += line.strip() + " "
        if line.rstrip().endswith((",", "\\")) or not buffer.strip():
            if not buffer.strip():
                buffer = ""
            continue
        stmt, buffer = buffer.strip(), ""
        rails_statement(src, stmt, start, stack, api_only)


def rails_statement(src, stmt, pos, stack, api_only):
    prefix, api, member, collection = stack[-1] if stack else ("", api_only, None, None)
    if re.match(r"end\b", stmt):
        if stack:
            stack.pop()
        return
    opens = bool(re.search(r"\bdo(?:\s*\|[^|]*\|)?$", stmt)) or bool(re.match(r"(?:if|unless|case|begin|def)\b", stmt))
    word = re.match(r"(\w+)", stmt)
    word = word.group(1) if word else ""
    rest = re.sub(r"\s+do(?:\s*\|[^|]*\|)?$", "", stmt[len(word):]).strip().strip("()")
    first = re.match(r"[\"']([^\"']*)[\"']|:(\w+)", rest)
    name = (first.group(1) if first.group(1) is not None else first.group(2)) if first else None
    child = (prefix, api, member, collection)

    def emit(verb, path):
        src.route([verb], path or "/", pos, page=not api and verb == "GET")

    if word in ("namespace", "scope"):
        option = ruby_option(stmt, "path")
        part = option.strip("\"':") if option else (name or "")
        is_api = api or bool(re.search(r"(?:^|/)api(?:/|$)", part)) or bool(re.search(r"format:\s*[\"':]+json", stmt))
        child = (join(prefix, part), is_api, None, None)
        if part:
            src.mount(child[0], pos)
    elif word in ("resources", "resource") and name:
        names = re.findall(r"(?:^|,\s*)(?::(\w+)|[\"']([^\"']+)[\"'])(?=\s*(?:,|$))", rest)
        only, exclude = ruby_option(stmt, "only"), ruby_option(stmt, "except")
        actions = [a for a in _RAILS_ACTIONS if not (api and a in ("new", "edit"))]
        if word == "resource":
            actions = [a for a in actions if a != "index"]
        if only is not None:
            actions = [a for a in actions if a in ruby_names(only)]
        if exclude is not None:
            actions = [a for a in actions if a not in ruby_names(exclude)]
        option = ruby_option(stmt, "path")
        for sym, quoted in names or [(name, "")]:
            root = join(prefix, option.strip("\"':") if option else sym or quoted)
            for action in actions:
                verb, tail = _RAILS_ACTIONS[action]
                emit(verb, root + (tail.replace("/:id", "") if word == "resource" else tail))
            single = (sym or quoted).rstrip("s")
            child = (root if word == "resource" else "%s/:%s_id" % (root, single), api,
                     root if word == "resource" else root + "/:id", root)
    elif word in ("member", "collection"):
        base_path = member if word == "member" else collection
        child = (base_path if base_path is not None else prefix, api, member, collection)
    elif word in ("get", "post", "put", "patch", "delete", "match"):
        via = ruby_option(stmt, "via")
        verbs = [word.upper()] if word != "match" else (http_methods(" ".join(ruby_names(via or ""))) or [ANY])
        on = ruby_option(stmt, "on")
        where = member if on == ":member" and member else collection if on == ":collection" and collection else prefix
        if name is not None:
            for verb in verbs:
                emit(verb, join(where, re.sub(r"\(\.:format\)|[()]", "", name)))
    elif word == "root":
        emit("GET", prefix or "/")
    elif word == "devise_for" or word == "use_doorkeeper":
        src.library_routes(pos)
    elif word == "mount":
        at = re.search(r"(?:=>|at:)\s*[\"']([^\"']+)", stmt)
        if "ActionCable" in stmt:
            src.socket(pos, at.group(1) if at else "/cable")
        else:
            src.mount(join(prefix, at.group(1)) if at else None, pos)
            src.library_routes(pos)
    if opens:
        stack.append(child)


# --- PHP: Laravel, Symfony ----------------------------------------------------------------------------

_PHP_LINK = re.compile(r"\s*->\s*(\w+)\s*(?=\()")


def parse_laravel(src):
    text = src.text
    if not re.search(r"\bRoute::|\$router->|\bBroadcast::channel", text):
        return
    ranges = Ranges()
    is_api = bool(re.search(r"(?:^|/)[\w-]*api[\w-]*(?:\.php$|/)", src.sub, re.I)) and "/web" not in src.sub.lower()
    file_prefix = "/api" if re.search(r"(?:^|/)api\.php$", src.sub, re.I) else ""
    for start in re.finditer(r"(?<![\w\\])(?:\\?(?:\w+\\)*Route::|\$router->)(\w+)\s*(?=\()", text):
        links, name, end = [], start.group(1), start.end()
        while True:
            call = call_at(text, end)
            if not call:
                break
            links.append((name, call[0], call[1]))
            nxt = _PHP_LINK.match(text, call[1])
            if not nxt:
                break
            name, end = nxt.group(1), nxt.end()
        prefix, pos = file_prefix + ranges.at(start.start()), start.start()
        options = {n: a for n, a, _ in links}
        for link, args, link_end in links:
            first = path_value(text, args[0]) if args else None
            if link == "prefix":
                prefix = join(prefix, first or "~")
            elif link == "group":
                own = "".join(join("", path_value(text, a[0]) or "~") for n, a, _ in links if n == "prefix" and a)
                if args and text[args[0][0]:args[0][1]].lstrip().startswith(("[", "array")):
                    m = re.compile(r"[\"']prefix[\"']\s*=>\s*[\"']([^\"']*)").search(text, args[0][0], args[0][1])
                    own = join(own, m.group(1)) if m else own
                if own:
                    src.mount(own, pos)
                    ranges.add(pos, link_end, own)
            elif link in ("get", "post", "put", "patch", "delete", "any", "options") and len(args) > 1:
                full = None if first is None else join(prefix, first) or "/"
                handler = text[args[1][0]:args[1][1]]
                src.route([ANY if link == "any" else link], full, pos, page=not is_api and link == "get" and "json(" not in handler)
            elif link == "match" and len(args) > 2:
                path = path_value(text, args[1])
                src.route(http_methods(text[args[0][0]:args[0][1]]), None if path is None else join(prefix, path), pos, page=not is_api)
            elif link in ("view", "livewire", "inertia") and len(args) > 1 and first is not None:
                src.add("page", "", join(prefix, first) or "/", pos)
            elif link in ("resource", "apiResource", "resources", "apiResources", "singleton"):
                names = [first] if link in ("resource", "apiResource", "singleton") else re.findall(
                    r"[\"']([^\"']+)[\"']\s*=>", text[args[0][0]:args[0][1]]) if args else []
                inline = text[args[2][0]:args[2][1]] if len(args) > 2 else ""
                chosen = {k: [w for a in options.get(k, ()) for w in literals(text, a)] or
                          re.findall(r"\w+", (re.search(r"[\"']%s[\"']\s*=>\s*\[([^\]]*)" % k, inline) or [0, ""])[1])
                          for k in ("only", "except")}
                for res in names:
                    laravel_resource(src, res, prefix, pos, link.startswith("api") or is_api, chosen, link == "singleton")
    for m in re.finditer(r"\bBroadcast::channel\s*\(", text):
        src.socket(m.start())
    for m in re.finditer(r"\bAuth::routes\s*\(|\bFortify::|\bPassport::routes\s*\(", text):
        src.library_routes(m.start())


def laravel_resource(src, name, prefix, pos, api, chosen, singleton):
    parts = (name or "~").strip("/").split(".")
    root = join(prefix, "/{id}/".join(parts))
    item = root if singleton else root + "/{id}"
    table = {"index": ("GET", root), "store": ("POST", root), "create": ("GET", root + "/create"), "show": ("GET", item),
             "edit": ("GET", item + "/edit"), "update": ("PUT", item), "destroy": ("DELETE", item)}
    if singleton:
        table = {k: table[k] for k in ("show", "edit", "update")}
    for action, (verb, path) in table.items():
        if (api and action in ("create", "edit")) or (chosen["only"] and action not in chosen["only"]) or action in chosen["except"]:
            continue
        src.route([verb], path, pos, page=not api and verb == "GET")


def parse_symfony(src):
    # Older projects keep @Route in doc comments, so this one reads the raw text.
    text, prefix, marks = src.raw, "", []
    for m in re.finditer(r"(?:#\[|^[ \t*]*@|,\s{0,40})(?:\w+\\)?(Route|ApiResource)\b\s*", text, re.M):
        before = text[max(0, m.start() - 200):m.start()].rsplit("\n", 1)[-1]
        if re.match(r"\s*(?://|#(?!\[))", before):
            continue
        marks.append(m)
    for i, m in enumerate(marks):
        if m.group(1) == "ApiResource":
            src.library_routes(m.start())
            continue
        call = call_at(text, m.end())
        if not call:
            continue
        args, end = call
        span = keyword(text, args, "path") or next((a for a in args if not re.match(r"\s*\w+\s*[:=]", text[a[0]:a[1]])), None)
        path = (literals(text, span) or ["~"])[0] if span else ""
        target = re.compile(r"\b(class|function)\s+\w+").search(text, end)
        if target and target.group(1) == "class":
            prefix = path
            src.mount(path, m.start())
            continue
        methods = keyword(text, args, "methods")
        verbs = http_methods(text[methods[0]:methods[1]]) if methods else []
        body = target.start() if target else end                  # several routes may share one function
        stop = next((n.start() for n in marks[i + 1:] if n.start() > body), len(text))
        page = bool(re.search(r"->render(?:Form|View)?\s*\(|[#@]\[?Template\b", text[end:stop]))
        src.route(verbs, join(join("", prefix), path) or "/", m.start(), page=page)


# --- Rust: Axum, Actix-web ----------------------------------------------------------------------------

def rust_ranges(src, pattern, chained=False):
    """chained: the prefix covers the .calls() after it (actix scope), not the call's own arguments."""
    ranges = Ranges()
    for m in re.finditer(pattern, src.text):
        call = call_at(src.text, m.end())
        if call and call[0]:
            path = path_value(src.text, call[0][0])
            end = call[1]
            while chained:
                link = re.compile(r"\s*\.\s*\w+\s*(?=\()").match(src.text, end)
                after = call_at(src.text, link.end()) if link else None
                if not after:
                    break
                end = after[1]
            ranges.add(m.start(), end, path or "")
            src.mount(path, m.start())
    return ranges


def parse_axum(src):
    text = src.text
    ranges = rust_ranges(src, r"\.nest\s*(?=\()")
    for m in re.finditer(r"\.route\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or len(call[0]) < 2:
            continue
        path = path_value(text, call[0][0])
        a, b = call[0][1]
        verbs, at = [], a
        for v in re.finditer(r"(?:\b(?:routing|axum)::|\.|(?<![\w.:]))(get|post|put|patch|delete|head|options|any|on)(?:_service)?\s*(?=\()", text[a:b]):
            if a + v.start() < at:
                continue                                          # inside the previous handler's arguments
            verbs.append(v.group(1))
            at = close_of(text, a + v.end()) or b
        if not verbs and "web::" in text[a:b]:
            continue
        src.route([ANY if v in ("any", "on") else v for v in verbs], None if path is None else join(ranges.at(m.start()), path),
                  m.start(), "%s#%d" % (src.rel, text.rfind("fn ", 0, m.start())))


def parse_actix(src):
    text = src.text
    ranges = rust_ranges(src, r"\bscope\s*(?=\()", chained=True)
    for m in re.finditer(r"#\[\s*(?:actix_web::)?(get|post|put|patch|delete|head|options|route)\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        verbs = [m.group(1)]
        if verbs == ["route"]:
            verbs = [x for a in call[0][1:] for x in http_methods(text[a[0]:a[1]])]
        src.route(verbs, path_value(text, call[0][0]), m.start(), src.rel)
    verb_re = re.compile(r"\bweb::(get|post|put|patch|delete|head|route)\s*\(\s*\)")
    for m in re.finditer(r"\bresource\s*(?=\()", text):
        call = call_at(text, m.end())
        if not call or not call[0]:
            continue
        verbs, at = [], call[1]
        while True:
            link = re.compile(r"\s*\.\s*\w+\s*(?=\()").match(text, at)
            nxt = call_at(text, link.end()) if link else None
            if not nxt:
                break
            verbs += [ANY if v == "route" else v for v in verb_re.findall(text, link.end(), nxt[1])]
            at = nxt[1]
        path = path_value(text, call[0][0])
        src.route(verbs, None if path is None else join(ranges.at(m.start()), path), m.start(), src.rel)
    for m in re.finditer(r"\.route\s*(?=\(\s*\")", text):
        call = call_at(text, m.end())
        verbs = verb_re.findall(text, m.end(), call[1]) if call else []
        if verbs:
            src.route([ANY if v == "route" else v for v in verbs],
                      join(ranges.at(m.start()), path_value(text, call[0][0]) or "~"), m.start(), src.rel)


# --- Registry -----------------------------------------------------------------------------------------

def js_import(*names):
    return r"(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(?\s*)[\"'](?:%s)[\"']" % "|".join(names)


def py_import(names):
    return r"^[ \t]*(?:from|import)[ \t]+(?:%s)\b" % names


FRAMEWORKS = [
    Framework("next", "Next.js", "js", parse_next, ("next",), configs=(r"next\.config\.\w+",)),
    Framework("express", "Express", "js", parse_js_router, ("express",), js_import("express")),
    Framework("fastify", "Fastify", "js", parse_js_router, ("fastify",), js_import("fastify")),
    Framework("nest", "NestJS", "js", parse_nest, ("@nestjs/core", "@nestjs/common"), js_import("@nestjs/common"),
              (r"nest-cli\.json",)),
    Framework("koa", "Koa", "js", parse_js_router, ("koa",), js_import("koa", "@koa/router", "koa-router")),
    Framework("hono", "Hono", "js", parse_js_router, ("hono",), js_import("hono", "@hono/zod-openapi")),
    Framework("react-router", "Remix / React Router", "js", parse_react_router,
              ("@remix-run/react", "@remix-run/node", "react-router", "react-router-dom", "@react-router/dev"),
              js_import("react-router", "react-router-dom"), (r"remix\.config\.\w+", r"react-router\.config\.\w+")),
    Framework("nuxt", "Nuxt", "js", parse_nuxt, ("nuxt", "nuxt3", "nuxt-edge"), configs=(r"nuxt\.config\.\w+",)),
    Framework("sveltekit", "SvelteKit", "js", parse_sveltekit, ("@sveltejs/kit",)),
    Framework("fastapi", "FastAPI", "python", parse_fastapi, ("fastapi",), py_import("fastapi")),
    Framework("django", "Django", "python", parse_django, ("django",), py_import("django"), (r"manage\.py",)),
    Framework("drf", "Django REST Framework", "python", parse_django, ("djangorestframework",), py_import("rest_framework")),
    Framework("flask", "Flask", "python", parse_flask, ("flask",), py_import("flask")),
    Framework("starlette", "Starlette", "python", parse_starlette, ("starlette",),
              py_import(r"starlette\.(?:applications|routing)")),
    Framework("gin", "Gin", "go", parse_go_upper, ("github.com/gin-gonic/gin",), r"\"github\.com/gin-gonic/gin\""),
    Framework("echo", "Echo", "go", parse_go_upper, ("github.com/labstack/echo",), r"\"github\.com/labstack/echo(?:/v\d+)?\""),
    Framework("fiber", "Fiber", "go", parse_go_title, ("github.com/gofiber/fiber",), r"\"github\.com/gofiber/fiber(?:/v\d+)?\""),
    Framework("chi", "Chi", "go", parse_go_title, ("github.com/go-chi/chi",), r"\"github\.com/go-chi/chi(?:/v\d+)?\""),
    Framework("nethttp", "Go net/http", "go", parse_go_std, ("github.com/gorilla/mux",),
              r"\bhttp\.(?:HandleFunc|Handle|NewServeMux)\(|\bmux\.NewRouter\("),
    Framework("spring", "Spring Boot", "jvm", parse_spring, ("spring-boot", "org.springframework.boot"),
              r"^import\s+org\.springframework\.(?:web|boot|stereotype\.Controller)"),
    Framework("aspnet", "ASP.NET Core", "dotnet", parse_aspnet, ("Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore"),
              r"^[ \t]*(?:global\s+)?using\s+Microsoft\.AspNetCore\.(?:Mvc|Builder)"),
    Framework("rails", "Ruby on Rails", "ruby", parse_rails, ("rails", "railties"), r"\bRails\.application\.routes\.draw\b"),
    Framework("laravel", "Laravel", "php", parse_laravel, ("laravel/framework", "laravel/lumen-framework"),
              r"^use\s+Illuminate\\Support\\Facades\\Route\b"),
    Framework("symfony", "Symfony", "php", parse_symfony, ("symfony/framework-bundle", "symfony/symfony"),
              r"^use\s+Symfony\\(?:Component\\Routing|Bundle\\FrameworkBundle)"),
    Framework("axum", "Axum", "rust", parse_axum, ("axum",), r"^[ \t]*use\s+axum\b"),
    Framework("actix", "Actix-web", "rust", parse_actix, ("actix-web",), r"^[ \t]*use\s+actix_web\b"),
]
FILE_BASED = {"next", "nuxt", "sveltekit"}   # their route folders sit beside the manifest

# ---------------------------------------------------------------------------------------------------
# 7. API specs
# ---------------------------------------------------------------------------------------------------

_SPEC_HINT = re.compile(r"^[ \t]*[\"']?(?:openapi|swagger)[\"']?[ \t]*:|[\"'](?:openapi|swagger)[\"']\s*:", re.M)
_SPEC_METHODS = {m.lower() for m in METHODS + EXTRA_METHODS}


def yaml_children(text, start, end, indent_over):
    """Direct child keys of a YAML block: (key, value, body start, body end, indent)."""
    rows, level, pos = [], None, start
    while pos < end:
        stop = text.find("\n", pos, end)
        stop = end if stop < 0 else stop
        line = text[pos:stop]
        s = line.strip()
        if s and not s.startswith("#"):
            indent = len(line) - len(line.lstrip(" "))
            if indent <= indent_over:
                break
            level = indent if level is None else level
            m = re.match(r" *(?:\"([^\"]*)\"|'([^']*)'|([^\s#:][^:#]*?|/[^\s]*?)) *:(?: +(.*))?$", line)
            if indent == level and m:
                if rows:
                    rows[-1][3] = pos
                rows.append([next(g for g in m.groups()[:3] if g is not None), (m.group(4) or "").strip(), stop + 1, end, indent])
        pos = stop + 1
    else:
        pos = end
    if rows:
        rows[-1][3] = min(rows[-1][3], pos)
    return rows


def spec_ref(scan, rel, ref):
    """Methods of a path item kept in another file of the repo."""
    target = os.path.normpath((parent(rel) + "/" if parent(rel) else "") + ref.split("#")[0]).replace("\\", "/")
    text = scan.repo.read(target) if ref.split("#")[0] and target in scan.repo.file_set else None
    if text is None or "#" in ref:
        return []
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return []
        return [k for k in data if k.lower() in _SPEC_METHODS]
    return [r[0] for r in yaml_children(text, 0, len(text), -1) if r[0].lower() in _SPEC_METHODS]


def parse_openapi(scan, rel, text):
    if not _SPEC_HINT.search(text):
        return
    found, title = [], ""
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(data, dict) or not ("openapi" in data or "swagger" in data) or not isinstance(data.get("paths"), dict):
            return
        info = data.get("info")
        title = str(info.get("title", "")) if isinstance(info, dict) else ""
        for path, item in data["paths"].items():
            if isinstance(item, dict):
                verbs = [k for k in item if k.lower() in _SPEC_METHODS]
                if not verbs and isinstance(item.get("$ref"), str):
                    verbs = spec_ref(scan, rel, item["$ref"]) or [ANY]
                at = text.find(json.dumps(path))
                found += [(v.upper(), path, text.count("\n", 0, max(at, 0)) + 1) for v in verbs]
    else:
        top = {r[0]: r for r in yaml_children(text, 0, len(text), -1)}
        if not ("openapi" in top or "swagger" in top) or "paths" not in top:
            return
        if "info" in top:
            title = next((r[1].strip("\"'") for r in yaml_children(text, top["info"][2], top["info"][3], 0) if r[0] == "title"), "")
        _, _, start, end, indent = top["paths"]
        for path, _, a, b, level in yaml_children(text, start, end, indent):
            if not path.startswith("/"):
                continue
            rows = yaml_children(text, a, b, level)
            verbs = [r[0] for r in rows if r[0].lower() in _SPEC_METHODS]
            ref = next((r[1].strip("\"'") for r in rows if r[0] == "$ref"), None)
            if not verbs and ref:
                verbs = spec_ref(scan, rel, ref) or [ANY]
            found += [(v.upper(), path, text.count("\n", 0, a)) for v in verbs]
    scan.spec_files.append(rel)
    # The same API is often saved as both JSON and YAML, so the title decides what is one API.
    for method, path, line in found:
        scan.results.add(("openapi", title or rel, method, normalize(path)),
                         Hit("openapi", method, path, "", rel, line, "openapi"))


_GQL_TYPE = re.compile(r"^[ \t]*(?:extend[ \t]+)?type[ \t]+(\w+)[^{}]*(?=\{)", re.M)
_GQL_OPERATION = re.compile(r"^[ \t]*(query|mutation|subscription)\b[ \t]*(\w+)", re.M)


def gql_fields(text, start):
    end, depth = close_of(text, start) or len(text), 0
    for m in re.finditer(r"[(){}\[\]]|\w+(?=\s*[(:])", text[start + 1:end - 1]):
        c = m.group()
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0:
            yield c, start + 1 + m.start()


def parse_graphql(scan, files):
    """Schema fields are the real operations. Named client documents count only when no schema exists."""
    texts, roots = {}, {"Query": "query", "Mutation": "mutation", "Subscription": "subscription"}
    for rel in files:
        raw = scan.repo.read(rel)
        if raw is None:
            continue
        texts[rel] = strip_comments(raw, "graphql")
        block = re.search(r"^[ \t]*(?:extend[ \t]+)?schema\b[^{}]*\{([^{}]*)\}", texts[rel], re.M)
        for kind, name in re.findall(r"\b(query|mutation|subscription)\s*:\s*(\w+)", block.group(1) if block else ""):
            roots[name] = kind
    scan.graphql_files = sorted(texts)
    schema, documents = [], []
    for rel, text in texts.items():
        for m in _GQL_TYPE.finditer(text):
            if m.group(1) in roots:
                schema += [(roots[m.group(1)], name, rel, text.count("\n", 0, at) + 1) for name, at in gql_fields(text, m.end())]
        documents += [(m.group(1), m.group(2), rel, text.count("\n", 0, m.start(1)) + 1) for m in _GQL_OPERATION.finditer(text)]
    scan.graphql_source = "schema" if schema else "client documents" if documents else "none"
    for kind, name, rel, line in schema or documents:
        scan.results.add(("graphql", kind, name), Hit("graphql", kind, name, "", rel, line, "graphql"))


# ---------------------------------------------------------------------------------------------------
# 8. Feature markers. These count files, not calls: one login module may hold twenty matches.
# ---------------------------------------------------------------------------------------------------

# The words after each label are a fast check: the pattern only runs when one of them is in the file.
AUTH_MARKERS = [
    ("login", "Login", "login log_in signin sign_in log-in sign-in authenticat auth( auth_ _auth devise requireauth withauth isauth ensureauth",
     re.compile(
        r"(?i)(?<![a-z])(?:log_?in|sign_?in|authenticate)(?:_?(?:user|view|required|handler|with\w*))?\s*\(|@login_required"
        r"|\b(?:is|ensure|require|with)_?Auth(?:enticated|entication)?\b|[\"'/](?:login|log-in|signin|sign-in)[\"'/]"
        r"|\bdevise\b|\bauthenticate_user!")),
    ("jwt", "JWT", "jwt jsonwebtoken jose", re.compile(r"(?i)(?<![a-z])jwt|jsonwebtoken|[a-z]Jwt(?=[A-Z(.])|\bJOSE\b|[\"']jose[\"']")),
    ("oauth", "OAuth / OIDC", "oauth openid oidc", re.compile(r"(?i)oauth|openid|\boidc")),
    ("saml", "SAML", "saml", re.compile(r"(?i)(?<![a-z])saml")),
    ("sso", "SSO", "sso single", re.compile(r"(?<![A-Za-z])(?:SSO|sso)(?![a-z])|[a-z]S(?:so|SO)(?![a-z])|\bSso(?=[A-Z])|(?i:single[ _-]?sign[ _-]?on)")),
    ("session", "Session", "session", re.compile(
        r"express-session|cookie-session|iron-session|getServerSession|useSession\s*\(|\breq(?:uest)?\.session\b|SessionMiddleware"
        r"|\bsession\s*\[|\bsession_start\b|\bHttpSession\b|HttpContext\.Session|AddSession\s*\(|\$_SESSION|gorilla/sessions"
        r"|gin-contrib/sessions|actix_session|tower_sessions|SESSION_COOKIE|[\"']sessionid[\"']")),
    ("roles", "Roles / permissions", "rbac role permission authori admin staff superuser secured gate:: pundit cancan granted casbin",
     re.compile(
        r"\bRBAC\b|\brbac\b|@Roles\s*\(|\bRolesGuard\b|(?i:\bhas_?(?:any_?)?(?:role|authority|permission)\b)|@PreAuthorize|@Secured\b"
        r"|\[Authorize\s*\(|RequireAuthorization|permission_classes|permission_required|PermissionRequiredMixin"
        r"|(?i:\b(?:require|check|verify|ensure|allow)_?(?:roles?|permissions?|admin)\b)|\bis_?(?:A|a)dmin\b|\bis_staff\b|\bis_superuser\b"
        r"|\bauthorize!|\bGate::|\bPundit\b|\bCanCan|\bisGranted\s*\(|\bcasbin\b")),
]
UPLOAD = re.compile(
    r"\bmulter\b|\bformidable\b|\bbusboy\b|@fastify/multipart|multipart/form-data|\bFiles?Interceptor\b|\bUploadFile\b|request\.files\b"
    r"|request\.FILES\b|\b(?:File|Image)Field\s*\(|\bMultiPartParser\b|\bMultipartFile\b|\bIFormFile(?:Collection)?\b|\.FormFile\s*\("
    r"|ParseMultipartForm|MultipartForm\b|has_(?:one|many)_attached|mount_uploader|->hasFile\s*\(|->file\s*\(|\bUploadedFile\b|\bFileType::class"
    r"|\bactix_multipart\b|extract::(?:\{[^{}]*)?Multipart\b|formData\.get(?:All)?\s*\(\s*[\"'](?:files?|image|avatar|upload|document|attachment)s?[\"']"
    r"|\bcreateUploadthing\b|\bcreatePresignedPost\b")
UPLOAD_WORDS = ("multer", "formidable", "busboy", "multipart", "file", "attached", "uploader", "presignedpost", "uploadthing")
WEBHOOK_PATH = re.compile(
    r"(?i)web[-_]?hooks?(?![a-z])|/ipn(?![a-z])"
    r"|(?:payments?|billing|checkout|stripe|paypal|razorpay|braintree|adyen|square|paddle|mollie|paystack|flutterwave|klarna)"
    r"[/\w-]*(?:callback|notify|notification|events?|return|success)")
WEBHOOK_WORD = re.compile(r"(?i)web[-_]?hooks?")
WEBHOOK_ADMIN = re.compile(r"(?i)web[-_]?hooks?/[\[{:<][^/]*id")
WEBHOOK_CODE = re.compile(
    r"\bwebhooks\.construct_?[eE]vent|\bWebhook\.construct_?[eE]vent|stripe-signature|Stripe-Signature|HTTP_STRIPE_SIGNATURE|X-Hub-Signature"
    r"|webhook\.ConstructEvent|\bverify_?[wW]ebhook\w*\s*\(|from\s+[\"']svix[\"']|x-razorpay-signature|EventUtility\.ConstructEvent")
ADMIN_SEGMENT = re.compile(r"(?i)^(?:super[-_]?)?admin(?:s|istration|istrator|[-_]?panel)?$|^internal$|^back[-_]?office$")
TENANT_ID = re.compile(r"(?i)(?:tenant|(?<![a-z])org(?:ani[sz]ation)?|workspace|(?<![a-z])account)s?[_-]?(?:id|slug|uuid|key)(?![a-z])")
TENANT_PARAM = re.compile(
    r"(?i)[\[{:<](?:\w+:)?\.{0,3}(?:tenant|org|organi[sz]ation|workspace)(?![a-z])"
    r"|(?:^|/)(?:tenant|org|organi[sz]ation|workspace)s?/[\[{:<]")
MIDDLEWARE_FILE = re.compile(r"(?i)middleware|guard|interceptor|(?<![a-z])filters?(?![a-z])|tenant|(?:^|/)proxy\.[jt]s$|(?:^|/)deps?\.py$|dependencies\.py$")

SOCKETS = {
    "js": re.compile(r"new\s+(?:WebSocketServer|WebSocket\.Server|WSServer|ws\.Server)\s*\(|@WebSocketGateway\s*\("),
    "python": re.compile(r"\bSocketIO\s*\(\s*\w|\bsocketio\.(?:Async)?Server\s*\(|\bwebsockets\.serve\s*\("),
    "go": re.compile(r"\bwebsocket\.(?:Accept|Upgrade|Handler)\s*\(|\b\w*[uU]pgrader\w*\.Upgrade\s*\("),
    "dotnet": re.compile(r"\.AcceptWebSocketAsync\s*\("),
    "ruby": re.compile(r"\bclass\s+\w+\s*<\s*ApplicationCable::Channel\b"),
    "rust": re.compile(r"\b\w+\s*:\s*(?:\w+::)*WebSocketUpgrade\b|\bWebSocketUpgrade\s*\(|\bws::start\s*\(|\bactix_ws::handle\s*\("),
}
_IO_CONNECTION = re.compile(r"\.on\s*\(\s*[\"'](?:connection|connect)[\"']")


def parse_features(src):
    text, results = src.text, src.scan.results
    low = text.lower()
    for marker, _, words, pattern in AUTH_MARKERS:
        m = pattern.search(text) if any(w in low for w in words.split()) else None
        if m:
            results.mark("auth:" + marker, src.rel, src.line(m.start()))
    m = UPLOAD.search(text) if any(w in low for w in UPLOAD_WORDS) else None
    if m:
        results.mark("upload", src.rel, src.line(m.start()))
    m = WEBHOOK_CODE.search(text) if any(w in low for w in ("webhook", "stripe", "x-hub", "svix", "razorpay", "eventutility")) else None
    if m:
        results.mark("webhook_code", src.rel, src.line(m.start()))
    if MIDDLEWARE_FILE.search(src.rel):
        m = TENANT_ID.search(text)
        if m:
            results.mark("tenant", src.rel, src.line(m.start()))
    if src.app is None:
        return
    src.parser = "features"
    found = list(SOCKETS[src.lang].finditer(text)) if src.lang in SOCKETS else []
    if src.lang == "js" and not any("@" in f.group() for f in found) and re.search(r"[\"'](?:socket\.io|ws)[\"']|WebSocket", text):
        # A connection handler per namespace says more than the one line that creates the server.
        found = list(_IO_CONNECTION.finditer(text)) or found
    for m in found:
        src.socket(m.start())


# ---------------------------------------------------------------------------------------------------
# 9. Stack detector and scan
# ---------------------------------------------------------------------------------------------------

MANIFESTS = {
    "package.json": "js", "pyproject.toml": "python", "Pipfile": "python", "setup.py": "python", "setup.cfg": "python",
    "go.mod": "go", "pom.xml": "jvm", "build.gradle": "jvm", "build.gradle.kts": "jvm", "Gemfile": "ruby",
    "composer.json": "php", "Cargo.toml": "rust",
}


# Seen in a manifest, but not read by any parser here. The output names them so the gap is not silent.
NOT_COUNTED = {
    "@trpc/server": "tRPC procedures", "@tanstack/react-router": "TanStack Router pages", "vue-router": "Vue Router pages",
    "@angular/router": "Angular pages", "astro": "Astro pages", "gatsby": "Gatsby pages", "@grpc/grpc-js": "gRPC services",
    "@hapi/hapi": "hapi routes", "elysia": "Elysia routes", "tornado": "Tornado routes", "aiohttp": "aiohttp routes",
    "sanic": "Sanic routes", "litestar": "Litestar routes", "sinatra": "Sinatra routes", "rocket": "Rocket routes",
    "google.golang.org/grpc": "gRPC services", "slim/slim": "Slim routes", "quarkus": "Quarkus routes", "micronaut": "Micronaut routes",
}


def manifest_lang(rel):
    name = base(rel)
    if name in MANIFESTS:
        return MANIFESTS[name]
    if name.endswith((".csproj", ".fsproj")):
        return "dotnet"
    if re.match(r"requirements.*\.(?:txt|in)$", name) or (base(parent(rel)) == "requirements" and name.endswith(".txt")):
        return "python"
    return None


def manifest_names(text, lang):
    """A test function: is this dependency declared in the manifest?"""
    if lang in ("js", "php"):
        try:
            data = json.loads(text)
            names = set()
            for field in ("dependencies", "devDependencies", "peerDependencies", "require"):
                if isinstance(data, dict) and isinstance(data.get(field), dict):
                    names |= set(data[field])
            return lambda dep: dep in names
        except (ValueError, RecursionError):
            return lambda dep: re.search(r"[\"']%s[\"']\s*:" % re.escape(dep), text) is not None
    if lang == "python":
        text = re.sub(r"#[^\n]*", "", text)
        return lambda dep: re.search(r"(?im)(?:^|[\"'])[ \t]*%s(?=[\s\[=<>~!;,\"'@]|$)" % re.escape(dep), text) is not None
    if lang == "ruby":
        return lambda dep: re.search(r"(?m)^[ \t]*gem\s*\(?\s*[\"']%s[\"']" % re.escape(dep), text) is not None
    if lang == "rust":
        return lambda dep: re.search(r"(?m)^[ \t]*(?:%s\s*(?:=|\.)|\[.*dependencies\.%s\])" % (re.escape(dep), re.escape(dep)), text) is not None
    return lambda dep: dep in text


class Scan:
    def __init__(self, root, excludes=()):
        self.repo = Repo(root, excludes)
        self.results = Results()
        self.apps = {}                       # folder -> App
        self.owners = {}                     # file -> App
        self.spec_files, self.graphql_files, self.graphql_source = [], [], "none"
        self._indexes = {}
        self.not_counted = set()
        self.run()

    def app(self, root):
        return self.apps.setdefault(root, App(root))

    def py_index(self, app):
        if app.root not in self._indexes:
            self._indexes[app.root] = PyIndex(self, app)
        return self._indexes[app.root]

    def run(self):
        source = [f for f in self.repo.files if ext_of(f) in LANG_BY_EXT and not TEST_FILE.search(base(f))]
        code = [f for f in source if LANG_BY_EXT[ext_of(f)] not in ("data", "graphql")]
        self.detect(code)
        langs = {lang for app in self.apps.values() for lang in app.langs()}
        for rel in code:
            lang = self.lang(rel)
            if lang in langs:
                owner = self.nearest(rel, lang)
                if owner:
                    self.owners[rel] = owner
        for rel in code:
            lang = self.lang(rel)
            if lang not in langs or (ext_of(rel) in (".md", ".mdx") and rel not in self.owners):
                continue
            raw = self.repo.read(rel)
            if raw is None or (len(raw) > 50000 and len(raw) > 1000 * (raw.count("\n") + 1)):
                continue                                          # unreadable, or a bundled one-line file
            src = Source(rel, lang, raw, self.owners.get(rel), self)
            if src.app:
                markdown = ext_of(rel) in (".md", ".mdx")         # a page in Next.js, documentation elsewhere
                for parser in dict.fromkeys(f.parser for f in src.app.frameworks.values() if f.lang == lang):
                    if markdown and parser is not parse_next:
                        continue
                    src.parser = parser.__name__
                    parser(src)
            if ext_of(rel) not in (".md", ".mdx"):
                parse_features(src)
        for rel in source:
            if LANG_BY_EXT[ext_of(rel)] == "data":
                raw = self.repo.read(rel)
                if raw is not None:
                    parse_openapi(self, rel, raw)
                    self.symfony_yaml(rel, raw)
        parse_graphql(self, [f for f in source if LANG_BY_EXT[ext_of(f)] == "graphql"])

    def symfony_yaml(self, rel, raw):
        owner = self.nearest(rel, "php")
        if not owner or "symfony" not in owner.frameworks or not re.search(r"(?:^|/)config/routes(?:\.ya?ml$|/.+\.ya?ml$)", rel):
            return
        src = Source(rel, "data", raw, owner, self)
        src.parser = "symfony_yaml"
        for _, _, start, end, indent in yaml_children(raw, 0, len(raw), -1):
            rows = {r[0]: r for r in yaml_children(raw, start, end, indent)}
            if "path" in rows and ("controller" in rows or "defaults" in rows):
                verbs = http_methods(rows["methods"][1]) if "methods" in rows else []
                page = bool(re.search(r"TemplateController|^\s+template:", raw[start:end], re.M))
                src.route(verbs, rows["path"][1].strip("\"'"), start, page=page)

    @staticmethod
    def lang(rel):
        lang = LANG_BY_EXT[ext_of(rel)]
        return "js" if lang == "md" else lang

    def nearest(self, rel, lang):
        """The closest folder above a file that has a detected stack in the file's language."""
        folder = rel
        while folder:
            folder = parent(folder)
            app = self.apps.get(folder)
            if app and lang in app.langs():
                return app
        return None

    def detect(self, code):
        manifest_dirs = defaultdict(set)     # lang -> folders
        for rel in self.repo.files:
            lang = manifest_lang(rel)
            if lang:
                folder = parent(rel)
                if base(folder) == "requirements":
                    folder = parent(folder)
                manifest_dirs[lang].add(folder)
                text = self.repo.read(rel)
                if text is None:
                    continue
                has = manifest_names(text, lang)
                for f in FRAMEWORKS:
                    if f.lang == lang and any(has(d) for d in f.manifest):
                        self.app(folder).frameworks[f.id] = f
                for dep, what in NOT_COUNTED.items():
                    if has(dep) and "nuxt" not in self.app(folder).frameworks:    # Nuxt bundles vue-router
                        self.not_counted.add((what, folder or "."))
            for f in FRAMEWORKS:
                if f.configs and f.configs.match(base(rel)):
                    self.app(parent(rel)).frameworks[f.id] = f
        for rel in code:                     # imports, for code whose manifest does not say
            lang = LANG_BY_EXT[ext_of(rel)]
            candidates = [f for f in FRAMEWORKS if f.lang == lang and f.imports]
            if not candidates:
                continue
            text = self.repo.read(rel)
            if text is None:
                continue
            for f in candidates:
                if not f.imports.search(text):
                    continue
                owner = self.nearest(rel, lang)
                if owner and (f.id in owner.frameworks or (f.id in ("express", "fastify") and "nest" in owner.frameworks)):
                    continue
                folder = parent(rel)
                while folder and folder not in manifest_dirs[lang]:
                    folder = parent(folder)
                if folder not in manifest_dirs[lang]:
                    folder = owner.root if owner else rel.split("/")[0] if "/" in rel else ""
                self.app(folder).frameworks[f.id] = f
        # A Next.js, Nuxt or SvelteKit app below a root manifest (Nx, Turborepo) has its own config file.
        # The root entry then only repeats it.
        for fid in FILE_BASED:
            roots = [r for r, a in self.apps.items() if fid in a.frameworks]
            folders = {"next": ("app", "src/app", "pages", "src/pages"), "nuxt": ("pages", "app", "server", "src"),
                       "sveltekit": ("src/routes",)}[fid]
            for r in roots:
                top = r + "/" if r else ""
                if len(roots) > 1 and not any(f.startswith(tuple(top + d + "/" for d in folders)) for f in self.repo.files):
                    del self.apps[r].frameworks[fid]
        for app in self.apps.values():
            if "react-router" in app.frameworks:
                top = app.root + "/" if app.root else ""
                inside = [f for f in self.repo.files if f.startswith(top + "app/")]
                config = next((f for f in inside if re.fullmatch(r"app/routes\.[jt]s", f[len(top):])), None)
                text = self.repo.read(config) if config else None
                if any(f.startswith(top + "app/routes/") for f in inside) and (text is None or "flatRoutes" in text):
                    app.variants["remix-flat"].add("")
        self.apps = {r: a for r, a in self.apps.items() if a.frameworks}


# ---------------------------------------------------------------------------------------------------
# 10. Output
# ---------------------------------------------------------------------------------------------------

# Shown on every run, before the counts.
ROUGH = "Rough count for a quick first estimate. It is not a fully accurate number."
DOES = ("Counts pages, API endpoints, real-time routes and API spec entries it can read in this folder",
        "Counts files that mention login, roles, uploads, webhooks, admin areas or tenant IDs",
        "Runs on this computer only: reads files, changes nothing, sends nothing")
DOES_NOT = ("Look for vulnerabilities, or tell you whether the code is secure",
            "Run your app, so routes created at runtime or added by libraries can be missing",
            "See your other repos, outside APIs, servers, cloud accounts or mobile apps",
            "Give a price or a time estimate")
ADVICE = ("When you have time, count your pages and endpoints by hand, or keep an up-to-date document of them. "
          "Use that number over this one.")


def notice():
    return (["NullStrike Security - scope count %s" % VERSION, "", ROUGH, "", "What it does"] + ["  + " + s for s in DOES]
            + ["What it does not do"] + ["  - " + s for s in DOES_NOT] + ["Our advice"]
            + ["  " + s for s in ADVICE.replace(". Use", ".\nUse").split("\n")] + [""])


NOTE = ("These are static, pattern-based counts from local source code. Confirm routes created at runtime and "
        "external APIs during scoping.")


def printable(text):
    """File names come from the repo, so drop control characters before they reach a terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def full_paths(results):
    return [h for h in results.of("page", "api", "ws", "mount") if h.path]


def is_callback(hit):
    """A route that receives webhooks or payment callbacks, not a screen or API that manages them."""
    if hit.kind != "api" or not WEBHOOK_PATH.search(hit.path):
        return False
    if WEBHOOK_WORD.search(hit.path):
        return hit.method in ("POST", ANY) and not WEBHOOK_ADMIN.search(hit.path)
    return hit.method in ("GET", "POST", ANY)


def admin_groups(results):
    """Distinct prefixes that end in an admin segment: /admin, /api/admin."""
    groups, routes = {}, []
    for h in full_paths(results):
        parts = normalize(h.path).split("/")
        for i, part in enumerate(parts):
            if ADMIN_SEGMENT.match(part):
                groups.setdefault((h.app, "/".join(parts[:i + 1]).lower()), h)
                if h.kind != "mount":
                    routes.append(h)
                break
    return groups, routes


def app_labels(scan, app):
    names = []
    for fid, f in app.frameworks.items():
        # NestJS pulls in Express or Fastify; name them only when the app defines routes on them directly.
        if fid in ("express", "fastify") and "nest" in app.frameworks and not any(
                h.app == app.root and h.parser == "parse_js_router" for h in scan.results.hits.values()):
            continue
        variants = sorted(v for v in app.variants.get(fid, ()) if v)
        names.append(f.name + (" (%s)" % ", ".join(variants) if variants else ""))
    return names


def summarize(scan):
    r = scan.results
    pages, apis, sockets = r.of("page"), r.of("api"), r.of("ws")
    dynamic = [h for h in pages if h.path and is_dynamic(h.path)]
    methods = Counter(h.method for h in apis)
    spec = r.of("openapi")
    spec_methods = Counter(h.method for h in spec)
    graphql = Counter(h.method for h in r.of("graphql"))
    routes = [h for h in full_paths(r) if h.kind != "mount"]
    webhooks = [h for h in routes if is_callback(h)]
    webhook_files = {h.file for h in webhooks}
    webhook_code = {f: n for f, n in r.files["webhook_code"].items() if f not in webhook_files}
    groups, admin_routes = admin_groups(r)
    # A mount counts only when none of the routes under it could be given their full path.
    known = {(h.app, normalize(h.path)) for h in routes}
    tenant = [h for h in routes + [m for m in r.of("mount") if not any(
        a == m.app and p.startswith(normalize(m.path)) for a, p in known)] if TENANT_ID.search(h.path) or TENANT_PARAM.search(h.path)]
    auth = {marker: r.files["auth:" + marker] for marker, _, _, _ in AUTH_MARKERS}
    auth_files = {}
    for found in auth.values():
        for file, line in found.items():
            auth_files[file] = min(line, auth_files.get(file, line))

    def by_method(counter):
        out = {m: counter.get(m, 0) for m in METHODS}
        out["OTHER"] = sum(counter.get(m, 0) for m in EXTRA_METHODS)
        out[ANY] = counter.get(ANY, 0)
        return out

    stacks = []
    for root in sorted(scan.apps):
        app = scan.apps[root]
        stacks.append({"path": root or ".", "stacks": app_labels(scan, app),
                       "ui_pages": sum(h.app == root for h in pages), "api_endpoints": sum(h.app == root for h in apis)})
    source_skips = [d for d in scan.repo.skipped_dirs
                    if base(d).lower() in SKIP_DIRS - NEVER_SOURCE - TEST_DIRS
                    and re.search(r"(?:^|/)(?:src|app|pages|routes|lib|internal|pkg|controllers|modules|api|server)/", d)]
    data = {
        "tool": "scope_count", "by": "NullStrike Security", "version": VERSION,
        "folder": base(scan.repo.root.replace(os.sep, "/")) or "/",
        "files_read": len(scan.repo.read_ok),
        "apps": stacks,
        "counts": {
            "ui_pages": {"total": len(pages), "static": len(pages) - len(dynamic), "dynamic": len(dynamic)},
            "api_endpoints": {"total": len(apis), "by_method": by_method(methods)},
            "openapi": {"spec_files": len(scan.spec_files), "total": len(spec), "by_method": by_method(spec_methods),
                        "may_overlap_with_code_routes": bool(scan.spec_files)},
            "graphql": {"files": len(scan.graphql_files), "counted_from": scan.graphql_source,
                        "queries": graphql["query"], "mutations": graphql["mutation"], "subscriptions": graphql["subscription"]},
            "realtime_routes": len(sockets),
            "server_actions": len(r.of("action")),
            "auth": {"files": len(auth_files), "by_marker": {m: len(f) for m, f in auth.items()}},
            "business_logic": {
                "file_upload_files": len(r.files["upload"]),
                "webhook_or_payment_callback_routes": len(webhooks) + len(webhook_code),
                "admin_route_groups": len(groups), "admin_routes": len(admin_routes),
                "tenant_routes": len(tenant), "tenant_middleware_files": len(r.files["tenant"]),
            },
        },
        "needs_confirming": {
            "routes_with_runtime_paths": sum(h.path is None for h in pages + apis),
            "library_route_sets": len(r.of("library")),
            "not_counted": [{"what": w, "path": p} for w, p in sorted(scan.not_counted)],
            "skipped_folders_in_source": len(source_skips),
        },
        "about": {"accuracy": ROUGH, "does": list(DOES), "does_not": list(DOES_NOT), "advice": ADVICE},
        "note": NOTE,
    }

    def places(hits):
        return sorted({(h.file, h.line) for h in hits})

    matches = {"UI pages, static": places([h for h in pages if h not in set(dynamic)]), "UI pages, dynamic": places(dynamic)}
    for method in METHODS + EXTRA_METHODS + (ANY,):
        matches["API endpoints, " + method] = places([h for h in apis if h.method == method])
    matches["OpenAPI endpoints"] = places(spec)
    matches["GraphQL operations"] = places(r.of("graphql"))
    matches["Real-time routes"] = places(sockets)
    matches["Next.js server actions"] = places(r.of("action"))
    for marker, label, _, _ in AUTH_MARKERS:
        matches["Auth, " + label] = sorted(auth[marker].items())
    matches["File uploads"] = sorted(r.files["upload"].items())
    matches["Webhook and payment callbacks"] = sorted(set(places(webhooks)) | set(webhook_code.items()))
    matches["Admin route groups"] = places(groups.values())
    matches["Tenant routes"] = places(tenant)
    matches["Tenant middleware"] = sorted(r.files["tenant"].items())
    matches["Library route sets"] = places(r.of("library"))
    matches["Skipped folders inside source"] = [(d, None) for d in source_skips]
    return data, {k: v for k, v in matches.items() if v}


def method_line(by):
    names = {"OTHER": "HEAD/OPTIONS", ANY: "any or unstated"}
    return ", ".join("%s %d" % (names.get(m, m), n) for m, n in by.items() if n)


def count_rows(data):
    """(label, value, detail) rows shared by the summary and the block to paste."""
    c = data["counts"]
    b = c["business_logic"]
    pages = c["ui_pages"]
    rows = [("UI pages / web routes", pages["total"], "%d static, %d dynamic" % (pages["static"], pages["dynamic"]) if pages["total"] else ""),
            ("API endpoints", c["api_endpoints"]["total"], method_line(c["api_endpoints"]["by_method"]))]
    if c["openapi"]["spec_files"]:
        rows.append(("OpenAPI endpoints", c["openapi"]["total"], "from %s, may overlap with the API endpoints above" % plural(c["openapi"]["spec_files"], "spec file")))
    if c["graphql"]["files"]:
        g = c["graphql"]
        rows.append(("GraphQL operations", g["queries"] + g["mutations"] + g["subscriptions"],
                     "%s, %s, %s%s" % (plural(g["queries"], "query", "queries"), plural(g["mutations"], "mutation"),
                                       plural(g["subscriptions"], "subscription"),
                                       ", from client documents" if g["counted_from"] == "client documents" else "")))
    if c["server_actions"]:
        rows.append(("Next.js server actions", c["server_actions"], "not in the API total"))
    rows.append(("WebSocket / real-time routes", c["realtime_routes"], ""))
    labels = {m: label for m, label, _, _ in AUTH_MARKERS}
    rows.append(("Files with auth or role checks", c["auth"]["files"],
                 ", ".join("%s %d" % (labels[m], n) for m, n in c["auth"]["by_marker"].items() if n)))
    rows.append(("Files handling uploads", b["file_upload_files"], ""))
    rows.append(("Webhook / payment callbacks", b["webhook_or_payment_callback_routes"], ""))
    rows.append(("Admin route groups", b["admin_route_groups"], "%s inside" % plural(b["admin_routes"], "route") if b["admin_route_groups"] else ""))
    tenants = b["tenant_routes"] + b["tenant_middleware_files"]
    rows.append(("Possible multi-tenancy", tenants, "%s, %s" % (
        plural(b["tenant_routes"], "route"), plural(b["tenant_middleware_files"], "middleware file")) if tenants else ""))
    return rows


def plural(n, one, more=None):
    return "%d %s" % (n, one if n == 1 else more or one + "s")


def confirm_lines(data):
    n, out = data["needs_confirming"], []
    if n["routes_with_runtime_paths"]:
        out.append("%s a path built at runtime. Counted, but the path is not readable." %
                   (plural(n["routes_with_runtime_paths"], "route") + (" has" if n["routes_with_runtime_paths"] == 1 else " have")))
    if n["library_route_sets"]:
        out.append("%s added by a library (for example an admin panel or login package). Those routes are not counted." %
                   (plural(n["library_route_sets"], "route set") + (" is" if n["library_route_sets"] == 1 else " are")))
    missed = defaultdict(list)
    for item in n["not_counted"]:
        missed[item["what"]].append(item["path"])
    for what, paths in missed.items():
        out.append("Not counted: %s, a dependency in %s." % (what, ", ".join(paths[:3]) + (" and %d more" % (len(paths) - 3) if len(paths) > 3 else "")))
    if n["skipped_folders_in_source"]:
        out.append("%s inside your source skipped by name (vendor, bin, out...). Run with --verbose to list them." %
                   plural(n["skipped_folders_in_source"], "folder"))
    return out


def split_apps(data):
    """Apps with routes, and the shared packages that only import a framework."""
    busy = [a for a in data["apps"] if a["ui_pages"] or a["api_endpoints"]]
    return busy, [a for a in data["apps"] if a not in busy]


def render_text(data, matches, verbose):
    out = notice() + ["-" * 60,
           "Folder: %s   Files read: %d" % (data["folder"], data["files_read"]), "", "Detected stacks"]
    busy, quiet = split_apps(data)
    if data["apps"]:
        width = min(40, max([len(a["path"]) for a in busy] or [0]))
        for a in busy:
            out.append("  %s  %s: %s, %s" % (a["path"].ljust(width), ", ".join(a["stacks"]),
                                             plural(a["ui_pages"], "page"), plural(a["api_endpoints"], "endpoint")))
        if quiet:
            out.append("  No routes found in: " + ", ".join("%s (%s)" % (a["path"], ", ".join(a["stacks"])) for a in quiet))
    else:
        out.append("  None of the supported frameworks were found, so routes are not counted.")
    rows = count_rows(data)
    out += ["", "Counts"]
    for label, value, detail in rows:
        out.append(("  %-31s %5d   %s" % (label, value, detail)).rstrip())
    confirm = confirm_lines(data)
    if confirm:
        out += ["", "Confirm by hand"] + ["  - " + line for line in confirm]
    if verbose:
        out += ["", "Where each count comes from (one line of code can hold several routes)"]
        for name, found in matches.items():
            out.append("  %s" % name)
            out += ["    %s" % (f if line is None else "%s:%d" % (f, line)) for f, line in found]
    out += ["", "Copy from here " + "-" * 45, "Scope count for %s (rough count, not exact)" % data["folder"]]
    for a in busy or quiet:
        out.append("Stack: %s%s" % (", ".join(a["stacks"]), "" if a["path"] == "." else " in %s" % a["path"]))
    out += ["%s: %d%s" % (label, value, " (%s)" % detail if detail else "") for label, value, detail in rows]
    out += ["To confirm: " + line for line in confirm if "--verbose" not in line]
    out += ["Counted locally with NullStrike Security scope_count %s" % VERSION, "-" * 60, "", "Note: " + NOTE]
    return "\n".join(printable(line) for line in out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scope_count.py", description="Count the pages, endpoints and other web scope of a repo before a pentest scoping call. "
        "Runs offline, changes nothing, prints counts only.", epilog="NullStrike Security, https://nullstrikesecurity.com")
    parser.add_argument("path", nargs="?", default=".", help="folder to count (default: the current folder)")
    parser.add_argument("--json", action="store_true", help="print the counts as JSON")
    parser.add_argument("--verbose", action="store_true", help="also list the file and line behind each count")
    parser.add_argument("--exclude", metavar="DIR", action="append", default=[],
                        help="also skip this folder: a name, or a path inside the repo. Can be repeated")
    parser.add_argument("--version", action="version", version="scope_count %s (NullStrike Security)" % VERSION)
    args = parser.parse_args(argv)
    if not os.path.isdir(args.path):
        parser.error("not a folder: %s" % printable(args.path))
    data, matches = summarize(Scan(args.path, args.exclude))
    if args.json:
        if args.verbose:
            data["matches"] = {k: [{"file": f, "line": n} if n else {"folder": f} for f, n in v] for k, v in matches.items()}
        text = json.dumps(data, indent=2)
        print("\n".join(notice()), file=sys.stderr)            # keeps the JSON on stdout valid
    else:
        text = render_text(data, matches, args.verbose)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "replace").decode(encoding))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        sys.exit(0)
