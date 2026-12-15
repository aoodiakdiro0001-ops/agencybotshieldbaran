# AgencyBotShieldBaran - show clients what AI crawlers cost

**Agencies: turn a raw `access.log` into a branded client report in one command - how much bandwidth GPTBot, ClaudeBot, Bytespider, Google-Extended and CCBot consume, which traffic comes from cloud ranges, and copy-ready block rules for robots.txt, Cloudflare WAF and Nginx.**

```bash
python3 agency_bot_shield.py analyze access.log --agency-name "Acme SEO"
python3 agency_bot_shield.py analyze access.log --agency-name "Acme" \
    --client-name "Globex" --logo logo.png --cloud-ranges cloudflare.txt \
    --bandwidth-cost 0.09
python3 agency_bot_shield.py demo --agency-name "Baran Agency" --bandwidth-cost 0.09
```

Python 3.8+ standard library only. The log never leaves your machine.

## The problem it solves

A client asks "why is the site slow / what are these bots / are we secure?" and you have a 500 MB access log. This tool parses it, attributes bandwidth to named AI crawlers, separates search engines from training crawlers from normal visitors, and produces a report the client can read in 30 seconds - plus the exact rules to stop the traffic.

## What you get

- **Nginx and Apache combined logs** - IP, path, status, bytes (`-` becomes 0), User-Agent; malformed lines are counted and skipped, never guessed.
- **A bot catalog** - `GPTBot`, `ClaudeBot`, `anthropic-ai`, `Bytespider`, `Google-Extended`, `CCBot`, `Meta-ExternalAgent`, `Amazonbot`, `Applebot-Extended` (training) · `Googlebot`, `Bingbot`, `YandexBot`, `PerplexityBot` (search) · `curl`, `python-requests`, `Go-http-client`, `HeadlessChrome` (automation) · human browsers.
- **Bandwidth accounting** - requests, bytes, % of bytes and % of requests per client, plus the training-bot total.
- **Cloud origin classification** - pass `--cloud-ranges` with your provider's CIDR list (Cloudflare, AWS, ...). Without it the report says so instead of guessing.
- **A branded HTML report** - agency name, client name, logo (PNG/JPG/WebP embedded as a data URI), date, hero number, an SVG bandwidth bar, per-bot table, top paths, and the three rule blocks.
- **Copy-ready rules** - `robots.txt`, a Cloudflare WAF expression + JSON, and an Nginx `map` + `return 403`.
- **Saving estimate** - only when you provide `--bandwidth-cost` ($/GB); otherwise it shows `n/a` instead of inventing a price.
- **`--json`** for your own dashboards.

## Proof from this build

```
$ python3 agency_bot_shield.py demo --agency-name "Baran Agency" \
    --bandwidth-cost 0.09 --cloud-ranges examples/cloud-ranges.txt
AI training bots: 4.38 MB (94.1% of bandwidth, 8 requests)
report: bot-shield-report.html
```

**12/12 unit tests pass** (`python3 -m unittest discover -s tests -v`): log parsing, `-` bytes, bot classification, CIDR loading and matching, totals and training share, skipped lines, cloud counts, rule generation, HTML escaping, the demo report, a missing log (exit 2) and JSON mode.

## What's in the ZIP

`agency_bot_shield.py` (single file, stdlib only), the 12-test suite, `examples/cloud-ranges.txt`, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. No network calls, no account, no API key.

## Honest scope

- **robots.txt is voluntary.** Only the WAF/Nginx rule enforces anything - whitelist your monitoring and your own scripts first.
- Bot identity comes from the User-Agent, which can be spoofed. Verified-bot checks need reverse DNS and provider ranges.
- Cloud classification is only as good as the CIDR list you provide.
- Bandwidth is what the log says; compressed vs uncompressed bytes depend on your server.
- The report is static HTML - no live dashboard.

---

# العربية - AgencyBotShieldBaran

**للوكالات: حوّل ملف `access.log` الخام إلى تقرير عميل باسم وكالتك في أمر واحد** — كم من الباندويث استهلكته بوتات تدريب الذكاء الاصطناعي (`GPTBot` · `ClaudeBot` · `Bytespider` · `Google-Extended` · `CCBot`)، وما الزيارات الآتية من نطاقات سحابية، مع قواعد حظر جاهزة للنسخ إلى `robots.txt` وCloudflare WAF وNginx.

- **يقرأ** سجلات Nginx وApache المدمجة (IP · المسار · الحالة · الحجم · User-Agent)، ويتخطى الأسطر التالفة ويعدّها بصدق.
- **يصنّف** بوتات التدريب مقابل محركات البحث مقابل المتصفحات البشرية والأتمتة، ويحسب النسبة المئوية للباندويث والطلبات.
- **تصنيف السحابة** عبر ملف CIDR تضعه أنت (`--cloud-ranges`)، وإن لم تضعه يقول التقرير ذلك بدل التخمين.
- **تقرير HTML احترافي** باسم الوكالة والعميل والشعار والتاريخ، مع رسم SVG وجدول لكل بوت وأكثر المسارات طلباً.
- **قواعد جاهزة:** `robots.txt` · تعبير Cloudflare WAF وJSON · خريطة Nginx مع `return 403`.
- **تقدير التوفير** يحسب فقط عند إدخال سعر `--bandwidth-cost` دولار/GB؛ وإلا يعرض `n/a` ولا يختلق رقماً.
- **12/12 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا شبكة وبلا حساب · السجل لا يغادر جهازك.
- **النطاق بصدق:** `robots.txt` طوعي ولا يمنع شيئاً فعلياً؛ الحظر الحقيقي عبر WAF/Nginx. هوية البوت من User-Agent وقد تُنتحل؛ والتصنيف السحابي يعتمد على قائمة CIDR التي توفرها.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** ai-bots, bandwidth, access-log, agency, seo, gptbot, claudebot, cloudflare, nginx, python, html-report, offline
