#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agency_bot_shield.py - AI bot bandwidth and security report for agencies.

Reads an Nginx/Apache access.log, measures how much traffic AI crawlers
consume, separates cloud-origin traffic (when you provide CIDR ranges),
and generates a client-ready HTML report with copy-ready blocking rules
for robots.txt, Cloudflare WAF and Nginx.

Python 3.8+ standard library only. Local: the log never leaves the machine.

Usage:
    python3 agency_bot_shield.py analyze access.log --agency-name "Acme SEO"
    python3 agency_bot_shield.py analyze access.log --cloud-ranges cf.txt
    python3 agency_bot_shield.py demo --agency-name "Baran Agency" --bandwidth-cost 0.09
"""
import argparse
import base64
import html
import ipaddress
import json
import os
import re
import sys
import time
from collections import OrderedDict

VERSION = "1.0.0"

LINE_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"
    r'"(?P<method>\S+)\s+(?P<path>[^"\s]*)\s*(?P<proto>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# name, pattern, kind
BOTS = [
    ("GPTBot", re.compile(r"GPTBot", re.I), "training"),
    ("ClaudeBot", re.compile(r"ClaudeBot", re.I), "training"),
    ("anthropic-ai", re.compile(r"anthropic-ai", re.I), "training"),
    ("Bytespider", re.compile(r"Bytespider", re.I), "training"),
    ("Google-Extended", re.compile(r"Google-Extended", re.I), "training"),
    ("CCBot", re.compile(r"CCBot", re.I), "training"),
    ("Meta-ExternalAgent", re.compile(r"Meta-ExternalAgent|FacebookBot", re.I), "training"),
    ("Amazonbot", re.compile(r"Amazonbot", re.I), "training"),
    ("Applebot-Extended", re.compile(r"Applebot-Extended", re.I), "training"),
    ("PerplexityBot", re.compile(r"PerplexityBot", re.I), "search"),
    ("Googlebot", re.compile(r"Googlebot", re.I), "search"),
    ("Bingbot", re.compile(r"bingbot", re.I), "search"),
    ("YandexBot", re.compile(r"YandexBot", re.I), "search"),
    ("DuckDuckBot", re.compile(r"DuckDuckBot", re.I), "search"),
    ("curl", re.compile(r"\bcurl/", re.I), "automated"),
    ("python-requests", re.compile(r"python-requests", re.I), "automated"),
    ("Go-http-client", re.compile(r"Go-http-client", re.I), "automated"),
    ("HeadlessChrome", re.compile(r"HeadlessChrome", re.I), "automated"),
]
TRAINING_DEFAULT = ["GPTBot", "ClaudeBot", "Bytespider", "Google-Extended", "CCBot"]

KIND_LABELS = {
    "training": "AI training",
    "search": "Search engine",
    "automated": "Other automation",
    "human": "Human browser",
    "unknown": "Unknown",
}
KIND_COLORS = {
    "training": "#dc2626",
    "search": "#2563eb",
    "automated": "#d97706",
    "human": "#16a34a",
    "unknown": "#64748b",
}


# --------------------------------------------------------------------- parsing
def parse_line(line):
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    raw_size = match.group("bytes")
    return {
        "ip": match.group("ip"),
        "path": match.group("path"),
        "status": match.group("status"),
        "bytes": 0 if raw_size == "-" else int(raw_size),
        "ua": match.group("ua") or "",
    }


def classify(ua):
    for name, pattern, kind in BOTS:
        if pattern.search(ua):
            return name, kind
    if re.search(r"Mozilla/|Chrome/|Safari/|Firefox/|Edg/", ua):
        return "Human browser", "human"
    if not ua:
        return "Unknown", "unknown"
    return "Other client", "automated"


def load_cloud_ranges(path):
    networks = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                networks.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue
    return networks


def is_cloud(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def human_bytes(value):
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return ("%d B" % value) if unit == "B" else ("%.2f %s" % (value, unit))
        value /= 1024
    return "%.2f TB" % value


def pct(part, whole):
    return round(part / whole * 100, 1) if whole else 0.0


# ------------------------------------------------------------------ aggregation
def analyze(lines, cloud_networks=None):
    totals = {"requests": 0, "bytes": 0, "skipped": 0}
    groups = {}
    statuses = {}
    paths = {}
    cloud = {"requests": 0, "bytes": 0}

    for line in lines:
        record = parse_line(line)
        if not record:
            totals["skipped"] += 1
            continue
        name, kind = classify(record["ua"])
        totals["requests"] += 1
        totals["bytes"] += record["bytes"]
        group = groups.setdefault(name, {"name": name, "kind": kind,
                                         "requests": 0, "bytes": 0})
        group["requests"] += 1
        group["bytes"] += record["bytes"]
        statuses[record["status"]] = statuses.get(record["status"], 0) + 1
        paths[record["path"]] = paths.get(record["path"], 0) + 1
        if cloud_networks and is_cloud(record["ip"], cloud_networks):
            cloud["requests"] += 1
            cloud["bytes"] += record["bytes"]

    ordered = sorted(groups.values(), key=lambda g: (-g["bytes"], g["name"]))
    for group in ordered:
        group["pct_bytes"] = pct(group["bytes"], totals["bytes"])
        group["pct_requests"] = pct(group["requests"], totals["requests"])

    training = [g for g in ordered if g["kind"] == "training"]
    training_bytes = sum(g["bytes"] for g in training)
    training_requests = sum(g["requests"] for g in training)

    return {
        "totals": totals,
        "groups": ordered,
        "training": {"requests": training_requests, "bytes": training_bytes,
                     "pct_bytes": pct(training_bytes, totals["bytes"]),
                     "names": [g["name"] for g in training] or TRAINING_DEFAULT},
        "cloud": {"configured": bool(cloud_networks),
                  "requests": cloud["requests"], "bytes": cloud["bytes"],
                  "pct_bytes": pct(cloud["bytes"], totals["bytes"])},
        "statuses": dict(sorted(statuses.items())),
        "top_paths": sorted(paths.items(), key=lambda kv: -kv[1])[:8],
    }


# ---------------------------------------------------------------------- rules
def robots_txt(bot_names):
    lines = ["# AI crawler policy - generated by AgencyBotShieldBaran",
             "# robots.txt is voluntary: pair it with the WAF rule below.", ""]
    for name in bot_names:
        lines += ["User-agent: %s" % name, "Disallow: /", ""]
    return "\n".join(lines)


def cloudflare_expression(bot_names):
    return "(" + " or ".join('(http.user_agent contains "%s")' % name
                            for name in bot_names) + ")"


def cloudflare_rule(bot_names):
    return ("# Cloudflare dashboard -> Security -> WAF -> Custom rules -> Create rule\n"
            "# Expression:\n%s\n# Action: Block\n\n"
            "# JSON export (adapt to the current API version):\n%s"
            % (cloudflare_expression(bot_names),
               json.dumps({"description": "Block AI training crawlers",
                           "expression": cloudflare_expression(bot_names),
                           "action": "block", "enabled": True}, indent=2)))


def nginx_config(bot_names):
    map_lines = ["map $http_user_agent $ai_training_bot {", "    default 0;"]
    for name in bot_names:
        map_lines.append("    ~*%s 1;" % name)
    map_lines.append("}")
    return "\n".join(map_lines) + """

server {
    # ... your existing server block ...
    if ($ai_training_bot) {
        return 403;
    }
}
# reload: nginx -t && nginx -s reload"""


# ----------------------------------------------------------------------- HTML
def _esc(value):
    text = str(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def bar_svg(groups, total_bytes):
    total = max(1, total_bytes)
    parts = []
    legend = []
    x = 0.0
    for group in groups:
        width = 880 * group["bytes"] / total
        if width <= 0:
            continue
        color = KIND_COLORS.get(group["kind"], "#64748b")
        parts.append(
            '<rect x="%.1f" y="16" width="%.1f" height="34" rx="5" fill="%s">'
            "<title>%s: %s</title></rect>" % (x, width, color, _esc(group["name"]),
                                             human_bytes(group["bytes"])))
        x += width
    for kind in ("training", "search", "automated", "human", "unknown"):
        if any(g["kind"] == kind for g in groups):
            legend.append('<span class="dot"><i style="background:%s"></i>%s</span>'
                          % (KIND_COLORS[kind], KIND_LABELS[kind]))
    if not parts:
        parts.append('<rect x="0" y="16" width="880" height="34" rx="5" fill="#e2e8f0"/>')
    return ('<svg viewBox="0 0 880 56" width="100%%" role="img" '
            'aria-label="Bandwidth by client type">%s</svg>'
            '<div class="legend">%s</div>' % ("".join(parts), "".join(legend)))


def render_html(data, meta):
    totals = data["totals"]
    training = data["training"]
    cost = meta["bandwidth_cost"]
    saved = training["bytes"] / (1024 ** 3) * cost if cost else 0.0
    rows = "".join(
        "<tr><td><span class='dot'><i style='background:%s'></i></span>%s</td>"
        "<td>%s</td><td>%d</td><td>%s</td><td>%s%%</td><td>%s%%</td></tr>" % (
            KIND_COLORS.get(g["kind"], "#64748b"), _esc(g["name"]),
            KIND_LABELS.get(g["kind"], g["kind"]), g["requests"],
            human_bytes(g["bytes"]), g["pct_bytes"], g["pct_requests"])
        for g in data["groups"])
    paths = "".join("<tr><td class='mono'>%s</td><td>%d</td></tr>" % (
        _esc(path), count) for path, count in data["top_paths"])
    bots = training["names"]
    cloud = data["cloud"]
    cloud_text = (
        "%s (%.1f%% of bandwidth) came from the CIDR ranges you provided."
        % (human_bytes(cloud["bytes"]), cloud["pct_bytes"])
        if cloud["configured"] else
        "Cloud origin was not classified: pass --cloud-ranges with your provider's "
        "CIDR list (Cloudflare, AWS, ...). Bot identity is separate and still measured."
    )
    logo = meta.get("logo_data")
    brand = ('<img class="logo" src="%s" alt="%s">' % (logo, _esc(meta["agency"]))
             if logo else '<div class="mark">%s</div>' % _esc(meta["agency"][:1].upper()))

    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Bot Bandwidth Report - {client}</title>
<style>
  body {{ margin: 0; padding: 36px 18px; background: #f1f5f9; color: #0f172a;
         font-family: -apple-system, Segoe UI, Roboto, sans-serif; }}
  .sheet {{ max-width: 960px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0;
           border-radius: 16px; padding: 34px 40px; }}
  .head {{ display: flex; justify-content: space-between; align-items: center; gap: 16px;
          flex-wrap: wrap; }}
  .brand {{ display: flex; align-items: center; gap: 12px; font-weight: 700; }}
  .mark {{ width: 40px; height: 40px; border-radius: 10px; background: #6366f1; color: #fff;
          display: flex; align-items: center; justify-content: center; font-size: 20px; }}
  .logo {{ max-height: 44px; max-width: 180px; }}
  .muted {{ color: #64748b; font-size: 13px; }}
  h1 {{ font-size: 26px; margin: 26px 0 6px; }}
  h2 {{ font-size: 17px; margin: 32px 0 10px; border-bottom: 2px solid #e2e8f0;
       padding-bottom: 6px; }}
  .hero {{ background: #0f172a; color: #fff; border-radius: 14px; padding: 22px 24px;
          margin-top: 18px; }}
  .hero b {{ font-size: 34px; color: #f87171; }}
  .hero span {{ color: #cbd5e1; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
           gap: 10px; margin-top: 14px; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; background: #f8fafc; }}
  .card b {{ display: block; font-size: 21px; }}
  .card span {{ color: #64748b; font-size: 11px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #e2e8f0; }}
  th {{ background: #f1f5f9; }}
  .dot i {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%;
           margin-right: 7px; }}
  .legend {{ font-size: 12px; color: #475569; margin-top: 6px; }}
  .legend .dot {{ margin-right: 14px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 10px;
        overflow-x: auto; font-size: 12px; line-height: 1.5;
        font-family: ui-monospace, Menlo, monospace; }}
  .mono {{ font-family: ui-monospace, Menlo, monospace; }}
  .note {{ background: #fffbeb; border: 1px solid #fde68a; color: #78350f; border-radius: 10px;
          padding: 12px 14px; font-size: 13px; }}
  footer {{ margin-top: 30px; font-size: 11px; color: #94a3b8; }}
  @media print {{ body {{ background: #fff; padding: 0; }}
    .sheet {{ border: 0; padding: 0; max-width: none; }} tr, pre {{ break-inside: avoid; }} }}
</style></head>
<body><div class="sheet">
  <div class="head">
    <div class="brand">{brand}<span>{agency}</span></div>
    <div class="muted">{stamp}</div>
  </div>

  <h1>AI crawler bandwidth report for {client}</h1>
  <div class="muted">Generated locally from your access log - no data was uploaded.</div>

  <div class="hero">
    <b>{training_h}</b> <span>of bandwidth went to AI training crawlers
    ({training_pct}% of all traffic, {training_req} requests).</span>
  </div>

  <div class="cards">
    <div class="card"><b>{requests}</b><span>total requests</span></div>
    <div class="card"><b>{total_h}</b><span>total bandwidth</span></div>
    <div class="card"><b>{training_h}</b><span>AI-training bandwidth</span></div>
    <div class="card"><b>{saved}</b><span>est. monthly saving at {cost}/GB</span></div>
  </div>

  <h2>Who is consuming the bandwidth</h2>
  {bar}
  <table><thead><tr><th>Client</th><th>Type</th><th>Requests</th><th>Bandwidth</th>
  <th>% bytes</th><th>% requests</th></tr></thead><tbody>{rows}</tbody></table>

  <h2>Cloud origin</h2>
  <p class="muted">{cloud_text}</p>

  <h2>Most requested paths</h2>
  <table><thead><tr><th>Path</th><th>Requests</th></tr></thead><tbody>{paths}</tbody></table>

  <h2>Block rules - copy ready</h2>
  <div class="note">robots.txt is voluntary. For real enforcement use the Cloudflare
  rule (or the Nginx map). Whitelist your monitoring and your own scripts first.</div>
  <h3>robots.txt</h3><pre>{robots}</pre>
  <h3>Cloudflare WAF</h3><pre>{cloudflare}</pre>
  <h3>Nginx</h3><pre>{nginx}</pre>

  <footer>{agency} · report generated {stamp} by AgencyBotShieldBaran {version}
  · log lines read: {requests}, skipped: {skipped} · MIT © 2026 Baran Avisat</footer>
</div></body></html>
""".format(
        client=_esc(meta["client"]), agency=_esc(meta["agency"]), brand=brand,
        stamp=_esc(meta["stamp"]), version=VERSION,
        training_h=human_bytes(training["bytes"]), training_pct=training["pct_bytes"],
        training_req=training["requests"], requests=totals["requests"],
        total_h=human_bytes(totals["bytes"]), skipped=totals["skipped"],
        saved=("$%.2f" % saved) if cost else "n/a",
        cost=("$%.2f" % cost) if cost else "0",
        bar=bar_svg(data["groups"], totals["bytes"]), rows=rows,
        cloud_text=_esc(cloud_text), paths=paths,
        robots=_esc(robots_txt(bots)), cloudflare=_esc(cloudflare_rule(bots)),
        nginx=_esc(nginx_config(bots)),
    )


# ----------------------------------------------------------------------- demo
DEMO_LINES = [
    '203.0.113.10 - - [15/Dec/2026:10:01:02 +0300] "GET /pricing HTTP/1.1" 200 48210 "-" "Mozilla/5.0 (Macintosh) Chrome/141.0 Safari/537.36"',
    '203.0.113.11 - - [15/Dec/2026:10:02:10 +0300] "GET /blog/seo-guide HTTP/1.1" 200 120400 "-" "Mozilla/5.0 (iPhone) Safari/604.1"',
    '20.171.44.9 - - [15/Dec/2026:10:03:00 +0300] "GET /blog/seo-guide HTTP/1.1" 200 120400 "-" "Mozilla/5.0 AppleWebKit/537.36 GPTBot/1.2"',
    '20.171.44.9 - - [15/Dec/2026:10:03:04 +0300] "GET /whitepaper.pdf HTTP/1.1" 200 2410000 "-" "Mozilla/5.0 AppleWebKit/537.36 GPTBot/1.2"',
    '160.79.104.10 - - [15/Dec/2026:10:04:00 +0300] "GET /pricing HTTP/1.1" 200 48210 "-" "Mozilla/5.0 ClaudeBot/1.0"',
    '160.79.104.10 - - [15/Dec/2026:10:04:02 +0300] "GET /case-study.pdf HTTP/1.1" 200 1810000 "-" "Mozilla/5.0 ClaudeBot/1.0"',
    '110.249.201.10 - - [15/Dec/2026:10:05:00 +0300] "GET / HTTP/1.1" 200 30200 "-" "Mozilla/5.0 Bytespider"',
    '110.249.201.10 - - [15/Dec/2026:10:05:09 +0300] "GET /blog HTTP/1.1" 200 88000 "-" "Mozilla/5.0 Bytespider"',
    '199.59.148.20 - - [15/Dec/2026:10:06:00 +0300] "GET /robots.txt HTTP/1.1" 200 410 "-" "CCBot/2.0"',
    '199.59.148.20 - - [15/Dec/2026:10:06:05 +0300] "GET /blog HTTP/1.1" 200 88000 "-" "CCBot/2.0"',
    '66.249.66.1 - - [15/Dec/2026:10:07:00 +0300] "GET / HTTP/1.1" 200 30200 "-" "Mozilla/5.0 Googlebot/2.1"',
    '66.249.66.1 - - [15/Dec/2026:10:07:03 +0300] "GET /pricing HTTP/1.1" 200 48210 "-" "Mozilla/5.0 Googlebot/2.1"',
    '203.0.113.12 - - [15/Dec/2026:10:08:00 +0300] "GET /api/status HTTP/1.1" 200 120 "-" "curl/8.7.1"',
    '203.0.113.13 - - [15/Dec/2026:10:09:00 +0300] "GET / HTTP/1.1" 200 30200 "-" "python-requests/2.31"',
    '203.0.113.14 - - [15/Dec/2026:10:10:00 +0300] "GET /assets/app.css HTTP/1.1" 200 9400 "-" "Mozilla/5.0 Firefox/140.0"',
]


# ------------------------------------------------------------------------ CLI
def build_report(args, lines):
    networks = load_cloud_ranges(args.cloud_ranges) if args.cloud_ranges else None
    data = analyze(lines, networks)
    stamp = time.strftime("%Y-%m-%d %H:%M")
    logo_data = None
    if args.logo:
        try:
            ext = os.path.splitext(args.logo)[1].lower()
            mime = {".png": "image/png", ".jpg": "image/jpeg",
                    ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(ext)
            if mime and os.path.getsize(args.logo) <= 1024 * 1024:
                with open(args.logo, "rb") as fh:
                    logo_data = "data:%s;base64,%s" % (
                        mime, base64.b64encode(fh.read()).decode("ascii"))
        except OSError:
            logo_data = None
    meta = {"agency": args.agency_name, "client": args.client_name,
            "stamp": stamp, "bandwidth_cost": args.bandwidth_cost,
            "logo_data": logo_data}
    if args.json:
        print(json.dumps({"tool": "agency-bot-shield", "version": VERSION,
                          "agency": meta["agency"], "client": meta["client"],
                          "summary": data}, ensure_ascii=False, indent=2))
        return 0
    out = os.path.abspath(args.out)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(render_html(data, meta))
    training = data["training"]
    print("AI training bots: %s (%.1f%% of bandwidth, %d requests)"
          % (human_bytes(training["bytes"]), training["pct_bytes"],
             training["requests"]))
    print("report: " + out)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="agency_bot_shield.py",
        description="AI bot bandwidth + security report for agencies (stdlib only).")
    parser.add_argument("--version", action="version", version="AgencyBotShieldBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")

    def common(p):
        p.add_argument("--agency-name", default="Your Agency")
        p.add_argument("--client-name", default="Your Client")
        p.add_argument("--logo", default=None, help="PNG/JPG logo embedded in the report")
        p.add_argument("--out", default="bot-shield-report.html")
        p.add_argument("--cloud-ranges", default=None,
                       help="file with one CIDR per line (Cloudflare/AWS ranges)")
        p.add_argument("--bandwidth-cost", type=float, default=0.0,
                       help="USD per GB, used for the saving estimate")
        p.add_argument("--json", action="store_true")

    analyze_cmd = sub.add_parser("analyze", help="parse an access.log")
    analyze_cmd.add_argument("log")
    common(analyze_cmd)
    demo_cmd = sub.add_parser("demo", help="synthetic log, no file needed")
    common(demo_cmd)

    args = parser.parse_args(argv)
    if args.command == "analyze":
        if not os.path.isfile(args.log):
            print("log not found: " + args.log, file=sys.stderr)
            return 2
        with open(args.log, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        return build_report(args, lines)
    if args.command == "demo":
        if args.agency_name == "Your Agency":
            args.agency_name = "Baran Agency"
        if args.client_name == "Your Client":
            args.client_name = "Acme SaaS"
        return build_report(args, DEMO_LINES)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
