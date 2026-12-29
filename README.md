# Web Traffic Monitor

An offline monitor for web server logs. It shows live and past traffic, learns what is normal for your site, raises alerts when something is not, and recommends configuration changes. It is one program with no dependencies, and it makes no network connections.

## Try it

    wtm demo

This writes four days of simulated traffic with planted incidents, then keeps adding live traffic with a flood every five minutes. Nothing is kept afterwards.

## Use it

Start `wtm` and open http://127.0.0.1:8686. Under **Sources** either:

- **follow** a log on the same computer, for example `/var/log/nginx/access.log*`, or
- **drop in** older files, plain, `.gz` or `.bz2`.

The same from a terminal:

    wtm --follow '/var/log/nginx/access.log*' --name "My shop"
    wtm analyze access.log access.log.1 access.log.2.gz     # report on past logs
    wtm analyze --json --fail-on critical access.log        # for scripts
    wtm check access.log                                    # how would this be read?
    wtm countries dbip-country-lite.mmdb.gz                 # update the country data
    wtm configs                                             # verify the history of config files
    wtm assemblies C:\inetpub\wwwroot\shop                  # unsigned or altered program files

`--fail-on` takes `info` (risk), `warning` (issue) or `critical`, and counts alerts at least that severe.

Your user needs permission to read the logs. On Debian and Ubuntu, membership of the `adm` group is enough.

Files are recognised by their content. Rotating, renaming, compressing or importing one twice does not count it twice.

## Log formats

Recognised automatically: Nginx, Apache, LiteSpeed, Lighttpd and Tomcat (common and combined, with or without a virtual host), IIS (W3C), Caddy (JSON), Traefik (text and JSON), HAProxy (`option httplog`), and Nginx or Apache writing JSON under common field names.

For another layout, paste your Nginx `log_format` or Apache `LogFormat` string as the format.

### Behind a proxy or CDN

It is best to let the web server log the visitor's address; Recommendations has the lines. If your log carries `X-Forwarded-For` instead, tick **Behind a proxy** or start with `--proxies 10.0.0.2,203.0.113.0/24`, naming the machines in front of your server. A visitor can write anything into this header, so the monitor reads it from the end and only believes entries that your own proxies wrote. With `--behind-proxy` alone, those are proxies on private addresses. **Changed in 1.4:** if your proxies or CDN have public addresses, you now have to name them.

## What raises an alert

| Alert | What it looks for |
|---|---|
| Spikes | Requests, visitors, bandwidth, 4xx, 5xx, response time, logins, attack requests or unusual queries far above the last hour and, after two days, above the same time on earlier days |
| Traffic stopped | A silence much longer than this site usually has |
| Attacks by one client | SQL and NoSQL injection, cross-site scripting, path traversal, requests aimed at internal addresses, command and template injection, known attacks on products such as SharePoint or Confluence, probing for secrets, attack tools, password guessing, scanning, floods. Adds up over 5 minutes and over 24 hours |
| Unreadable lines | Log lines that do not fit the format, which a visitor may cause on purpose to hide |
| Unusual query | Parameters or values that do not fit what each page normally receives |
| Unusual method | Methods the site or page does not use, refused methods, and shifts in the mix of methods |
| Security change | A protected page answered without sign-in, a page accepting a new method, weaker or no encryption, an account used from a new network and browser at once |
| Address range | Many addresses in one range (/24, neighbouring /24s, or IPv6 /48) acting together |
| Paired addresses | An unrelated address repeating another's rare requests, or one account alternating between two networks |
| Technology mismatch | Pages of a kind the site does not have, such as `.php` on an ASP.NET site. It learns what a site is built with from the pages it serves; add more under Settings |
| Blacklisted address | A visit from an address on your blacklist |
| Config file | A watched file changed, appeared or disappeared |
| Assembly | An unsigned `.dll` or `.exe`, or one altered after signing |
| Sensitive file | A file such as `.env` or a database dump that was served, or a page named like a known web shell that answered |
| Your own rules | Any measure above or below a limit you set |

Alerts have three severities: **Critical** (red octagon) needs action now, **Issue** (orange triangle) deserves a look, and **Risk** (blue diamond) is worth knowing and often harmless.

Under **Settings, Detection rules** every rule can be switched off, given a fixed severity, and tuned with its own limit or sensitivity. Rules that look at single requests can leave out pages, for example a search page that legitimately receives SQL words. Saving examines the stored history again and shows how the number of alerts changed. Left-out pages apply to requests read from then on. When one alert has several causes, the most severe rule counts.

Alerts appear in the dashboard, optionally as browser notifications, and are added to `alerts.jsonl` in the data folder. To act on them, start the monitor with `--on-alert /path/to/program`. The program receives the alert as JSON on standard input, and `WTM_TITLE`, `WTM_SEVERITY` and `WTM_SOURCE` as environment variables.

If an incident gets worse, it is passed on again with the same `id`, a higher `grade` and `"update": true`. If you had marked it as handled, it opens again.

## Ratings of requests

Every request, live or past, has a rating with its own colour and symbol:

| Rating | Meaning |
|---|---|
| OK, green | Nothing wrong was seen |
| Potentially suspicious, orange outline | Ordinary by itself, but the same address sent suspicious traffic within 24 hours of it (adjustable) |
| Suspicious, solid orange | The request itself stands out, or it was part of the activity behind an alert |
| Blacklisted, red | The address is on your blacklist |
| Whitelisted, green shield | The address is on your whitelist |

A rating is about the address, and offices, schools and mobile networks share addresses, so "potentially suspicious" is a hint, not a verdict.

The table under **Requests** goes on for as long as you scroll. It only keeps the rows near the ones you are looking at, so memory stays low however far you go. It stops at 300,000 requests, which is about as tall as browsers can show; choose an earlier period to see older ones.

## Whitelist and blacklist

Manage both under **Lists**: add, edit and remove addresses, ranges (`a - b`) and CIDR blocks, each with a note. Alerts and requests also have buttons for it.

**Whitelist:** for servers you trust, such as your own security scanner. Their requests stay in the log, marked as whitelisted, but raise no alerts and count in no measure, spike or recommendation about threats. There is one exception: if a whitelisted server was actually given a sensitive file, such as `/.env`, you are still told, because anyone else can fetch it too. Whitelisting also applies to stored history, and removing an entry brings its alerts back.

**Both lists:** if an address is on both, the narrower entry wins and the blacklist wins a tie. Your whitelist always wins over list files.

**Change history:** every change to a list adds a hash-chained record and an alert.

| Change | What happens |
|---|---|
| Made in the app | Recorded, reported as a risk |
| `settings.json` edited while the monitor runs | Critical alert, and your entries are put back |
| `settings.json` edited while the monitor is off | Critical alert at the next start; the edited list is in use |
| A list file changed, added or removed | Recorded and reported; an issue if it was removed or lost more than half its entries |

Someone who can write to the data folder could replace the whole history. Keep a copy of the latest record hash elsewhere if that matters to you.

**Blacklist:** besides your own entries, you can load list files: one address, range (`a - b`) or CIDR block on each line, with `#` or `;` comments. Files copied into the `blacklists` folder inside the data folder are picked up within seconds, so a scheduled copy keeps them current. The monitor marks and reports these visitors but does not block them; Recommendations has the lines for your web server.

## Countries

Country data from DB-IP (June 2026) is built in. The monitor never downloads anything. To update, get the free monthly "IP to Country Lite" file from db-ip.com/db/download/ip-to-country-lite on any computer, then add it under Settings, run `wtm countries FILE`, or copy it into the data folder as `countries.db`. MaxMind GeoLite2 country files work too. The monitor reminds you when the data is three months old.

Treat countries as a guide. In a test of 200,000 random IPv4 addresses, the built-in data agreed with an independent database (geo-whois-asn-country) on 94%. VPNs, proxies and mobile networks can show a different country from the real person.

## Config files and assemblies

Under **Config files**, or with `--watch-config PATH`, name the files or folders to watch. The monitor hashes them about four times a minute. Every change adds a record to `config-chain.jsonl` and raises an alert. Only hashes are kept, never content.

Each record contains the hash of the record before it, so editing or removing an old record breaks the chain, and the monitor raises an alert. `wtm configs` recalculates it and exits with status 2 if it is broken. To check it without this program: the `hash` of a line is the SHA-256 of that line without its `hash` field. Someone with full control of the computer could rebuild the whole chain, so note the latest hash elsewhere now and then; `wtm configs --contains HASH` tells whether it is still part of the history.

`--watch-app FOLDER` checks every `.dll` and `.exe` in a site for a publisher signature (Authenticode) and, for .NET, a strong name. The two are reported separately, because a strong name only identifies a file and anyone can make one. A site's own builds are often unsigned; add their names, such as `Shop.*.dll`, to stop alerts about that. The check proves a file is what its signer signed. It does not check whether the signer's certificate is trusted or was withdrawn, and Windows files signed through a catalog appear as unsigned.

## Recommendations

The **Recommendations** page proposes changes based on the last seven days: settings of the monitor, which you can apply with one click, and configuration for Nginx, Apache, IIS, Caddy, HAProxy or Traefik, which you copy yourself. The monitor never changes a web server.

## What it cannot see

- Anything the log leaves out: request bodies, response headers, and usually TLS versions and response times until you log them. The first recommendations cover this.
- Attacks without a recognisable form. The monitor knows many disguises, but no list is complete, and the one of attacks on products is as old as the program. "No alerts" does not prove that nothing happened.
- An attacker who changes address on every request and never repeats a page. Only the overall counts would show it.
- Learning takes time. Spikes need 15 minutes of history, daily patterns two full days, and query and access habits a few hundred requests a page. Importing older logs gives it all of this at once.

## Privacy and security

- All data stays in the data folder (shown at start, change it with `--data`). It holds visitors' addresses, so protect it like the logs. Older data is deleted after 30 days, counted from the newest request; change this in Settings.
- Values of URL parameters such as `password` and `token` are hidden before anything is stored.
- The dashboard only answers this computer. To reach it from others, give a password, and preferably a certificate:

      wtm --listen 0.0.0.0:8686 --password-file pw.txt --tls-cert cert.pem --tls-key key.pem

  Any user name works. Without a certificate the password travels unencrypted.

## Run it as a service (Linux)

Edit the paths in `wtm.service`, then:

    sudo cp wtm /usr/local/bin/
    sudo cp wtm.service /etc/systemd/system/
    sudo systemctl enable --now wtm

## Build from source

Needs Go 1.24 or later, and no network access.

    make          # build the program and run the tests
    make test     # only the tests
    make check    # also check formatting and likely mistakes
    make dist     # packages for Windows, macOS and Linux, in dist/
    make help     # everything else

On Windows, `make.bat` has the same targets and needs nothing but Go. In PowerShell, write `.\make test` instead of `make test`.

Third-party data in the program is listed in `THIRD-PARTY.md`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Bundled third-party data has its own terms, see [THIRD-PARTY.md](THIRD-PARTY.md).
