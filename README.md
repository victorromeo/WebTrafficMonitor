# Web Traffic Monitor

An offline monitor for web server logs. It shows live and past traffic, learns what is normal for your site, raises alerts when something is not, and recommends configuration changes. It is one program with no dependencies, and it makes no network connections.

## Try it

    wtm demo

This writes four days of simulated traffic with planted incidents, then keeps adding live traffic with a flood every five minutes. Nothing is kept afterwards.

## Use it

Start `wtm`. It prints a link that opens the dashboard, with a key only you have; your browser then remembers it for 30 days. `wtm link` prints the link again. Under **Sources** either:

- **follow** a log on the same computer, for example `/var/log/nginx/access.log*`, or
- **drop in** older files, plain, `.gz` or `.bz2`.

The same from a terminal:

    wtm --follow '/var/log/nginx/access.log*' --name "My shop"
    wtm analyze access.log access.log.1 access.log.2.gz     # report on past logs
    wtm analyze --json --fail-on critical access.log        # for scripts
    wtm check access.log                                    # how would this be read?
    wtm countries dbip-country-lite.mmdb.gz                 # update the country data
    wtm link                                                # the link that opens the dashboard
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
| Log problems | A followed log that cannot be read, lost lines from its end, was emptied, or has been silent far longer than ever before |
| Attack spread out | Attack requests that each come from a client that sent too few to be reported by itself, added up for the whole site over an hour and over a day |
| Attacks by one client | SQL and NoSQL injection, cross-site scripting, path traversal, requests aimed at internal addresses, command and template injection, known attacks on products such as SharePoint or Confluence, probing for secrets, attack tools, password guessing, scanning, floods. Adds up over 5 minutes and over 24 hours |
| Unreadable lines | Log lines that do not fit the format, which a visitor may cause on purpose to hide |
| Unusual query | Parameters or values that do not fit what each page normally receives |
| Unusual method | Methods the site or page does not use, refused methods, and shifts in the mix of methods |
| Security change | A protected page answered without sign-in, whether it normally refuses strangers or sends them to a sign-in page, a page accepting a new method, weaker or no encryption, an account used from a new network and browser at once |
| Address range | Many addresses in one range (/24, neighbouring /24s, or IPv6 /48) acting together |
| Paired addresses | An unrelated address repeating another's rare requests, or one account alternating between two networks |
| Technology mismatch | Pages of a kind the site does not have, such as `.php` on an ASP.NET site. It learns what a site is built with from the pages it serves; add more under Settings |
| Blacklisted address | A visit from an address on your blacklist |
| Config file | A watched file changed, appeared or disappeared |
| Assembly | An unsigned `.dll` or `.exe`, one altered after signing or signed with a certificate its maker created, a change of signer, and every other change to a program file |
| Sensitive file | A file such as `.env` or a database dump that was served, or a page named like a known web shell that answered |
| Normal redefined | The monitor learned that something it used to report is normal now |
| The monitor itself | Changed settings and lists, an altered history, repeated failed sign-ins to the dashboard |
| Your own rules | Any measure above or below a limit you set |

Alerts have three severities: **Critical** (red octagon) needs action now, **Issue** (orange triangle) deserves a look, and **Risk** (blue diamond) is worth knowing and often harmless.

Under **Settings, Detection rules** every rule can be switched off, given a fixed severity, and tuned with its own limit or sensitivity. Rules that look at single requests can leave out pages, for example a search page that legitimately receives SQL words. The rules that guard the monitor itself are always on. Saving examines the stored history again and shows how the number of alerts changed. Left-out pages apply to requests read from then on. Requests that a rule would have marked are shown as ignored, and Recommendations reminds you while a rule about attacks is off. When one alert has several causes, the most severe rule counts.

One SQL injection, path traversal or command injection is enough for an alert when the server answers it with success, and that alert is critical. One command injection is also reported when the answer was an error or a redirect, because the command can have run all the same.

A sensitive file that was served keeps its alert open for a day. Once the server refuses it, being served again is a new alert.

To tell a leaked file from a site that answers everything with the same page, the monitor compares the sizes of answers. If your log has no sizes, it reports more rather than less, and Recommendations has the lines that add them. On IIS, that is the field **Bytes Sent**.

A limit raised far above the usual one, or pages left out until nothing is left, silences a rule as well as switching it off. The first is a reminder under Recommendations; the second is refused.

### What counts as normal

The monitor learns from your visitors, and one of them could try to teach it something wrong. Once a page's habits are known, a new parameter, wider values or a new method only become normal when visitors from five networks (IPv4 /24 or IPv6 /48) used them over more than a day. A sensitive page such as an admin tool needs 25 networks and three days. Each change is reported. A page that refused strangers stays protected until you say otherwise: Recommendations asks you. After a release that adds parameters, expect a day of alerts about unusual queries. What was learned is kept over a restart.

Alerts appear in the dashboard, optionally as browser notifications, and are added to `alerts.jsonl` in the data folder. To act on them, start the monitor with `--on-alert /path/to/program`. The program receives the alert as JSON on standard input, and `WTM_TITLE`, `WTM_SEVERITY` and `WTM_SOURCE` as environment variables. It gets one alert at a time and has 30 seconds for each. If more than 200 are waiting, the newest are only written to `alerts.jsonl`, and `WTM_MISSED` tells the next run how many that were.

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
| Ignored, grey | A detection matched, but the rule is off or leaves out this page |

A rating is about the address, and offices, schools and mobile networks share addresses, so "potentially suspicious" is a hint, not a verdict.

The table under **Requests** goes on for as long as you scroll. It only keeps the rows near the ones you are looking at, so memory stays low however far you go. It stops at 300,000 requests, which is about as tall as browsers can show; choose an earlier period to see older ones.

## Silencing one alert

If an alert about one address is harmless, choose **Silence this for…** on it. That one kind of alert about that one address stays silent for 1 to 90 days, and everything else the address does is still reported. Lists shows what is silenced and lets you end it early.

## Whitelist and blacklist

Manage both under **Lists**: add, edit and remove addresses, ranges (`a - b`) and CIDR blocks, each with a note. Alerts and requests also have buttons for it.

**Whitelist:** for servers you trust completely, such as your own security scanner. An entry can be at most a /16, or a /32 for IPv6. Their requests stay in the log, marked as whitelisted, but raise no alerts and count in no measure, spike or recommendation about threats. There is one exception: if a whitelisted server was actually given a sensitive file, such as `/.env`, you are still told, because anyone else can fetch it too. Whitelisting also applies to stored history, and removing an entry brings its alerts back.

**Both lists:** if an address is on both, the narrower entry wins and the blacklist wins a tie. Your whitelist always wins over list files.

**Change history:** every change to a list, or to any other setting that decides what is reported, adds a hash-chained record and an alert.

| Change | What happens |
|---|---|
| Made in the app | Recorded, reported as a risk |
| `settings.json` edited while the monitor runs | Critical alert, and the earlier version is put back |
| `settings.json` edited while the monitor is off | Critical alert at the next start; the edited version is in use |
| A list file changed, added or removed | Recorded and reported; an issue if it was removed or lost more than half its entries |

Someone who can write to the data folder could replace the whole history. Keep a copy of the latest record hash elsewhere if that matters to you.

**Blacklist:** besides your own entries, you can load list files: one address, range (`a - b`) or CIDR block on each line, with `#` or `;` comments. Files copied into the `blacklists` folder inside the data folder are picked up within seconds, so a scheduled copy keeps them current. The monitor marks and reports these visitors but does not block them; Recommendations has the lines for your web server.

## Countries

Country data from DB-IP (June 2026) is built in. The monitor never downloads anything. To update, get the free monthly "IP to Country Lite" file from db-ip.com/db/download/ip-to-country-lite on any computer, then add it under Settings, run `wtm countries FILE`, or copy it into the data folder as `countries.db`. MaxMind GeoLite2 country files work too. The monitor reminds you when the data is three months old.

Treat countries as a guide. In a test of 200,000 random IPv4 addresses, the built-in data agreed with an independent database (geo-whois-asn-country) on 94%. VPNs, proxies and mobile networks can show a different country from the real person.

## Config files and assemblies

Under **Config files**, or with `--watch-config PATH`, name the files or folders to watch. The monitor hashes them about four times a minute. Every change adds a record to `config-chain.jsonl` and raises an alert. Only hashes are kept, never content.

Each record contains the hash of the record before it, so editing or removing an old record breaks the chain, and the monitor raises an alert. `wtm configs` recalculates it and exits with status 2 if it is broken. To check it without this program: the `hash` of a line is the SHA-256 of that line without its `hash` field. Someone with full control of the computer could rebuild the whole chain, so note the latest hash elsewhere now and then; `wtm configs --contains HASH` tells whether it is still part of the history.

`--watch-app FOLDER` checks every `.dll` and `.exe` in a site for a publisher signature (Authenticode) and, for .NET, a strong name. The two are reported separately, because a strong name only identifies a file and anyone can make one. A site's own builds are often unsigned; add their names, such as `Shop.*.dll`, to stop alerts about that; changes to them are then only noted as a risk. The check proves a file is what its signer signed. It does not check whether the signer's certificate is trusted or was withdrawn, and Windows files signed through a catalog appear as unsigned.

## Recommendations

The **Recommendations** page proposes changes based on the last seven days: settings of the monitor, which you can apply with one click (never one that makes it less watchful), and configuration for Nginx, Apache, IIS, Caddy, HAProxy or Traefik, which you copy yourself. The monitor never changes a web server.

## Newer attacks on products

The program knows addresses that attacks on well-known products use, as of December 2026. To add newer ones yourself, put a file `attacks.txt` in the data folder. Each line has a name and one or more texts that must all appear in the address, separated by `|`; at least one of them needs 6 characters. Lines with `#` are comments.

    Acme portal | /acme/setup.do | step=9

It is read again within seconds of a change, and counts for requests read from then on.

## What it cannot see

- Anything the log leaves out: request bodies, response headers, and usually TLS versions and response times until you log them. The first recommendations cover this.
- Attacks without a recognisable form. The monitor knows many disguises, but no list is complete, and the one of attacks on products is as old as the program, unless you add to it. "No alerts" does not prove that nothing happened.
- An attacker who changes address on every request, whose requests are all refused, and who sends fewer than 30 an hour and 150 a day. Nothing is reported then.
- Who really signed in with a form. The log only shows the redirect that followed, so someone who imitates that pattern can look signed in.
- Learning takes time. Spikes need 15 minutes of history, daily patterns two full days, and query and access habits a few hundred requests a page. Importing older logs gives it all of this at once.

## Privacy and security

- All data stays in the data folder (shown at start, change it with `--data`). It holds visitors' addresses, so protect it like the logs. Older data is deleted after 30 days, counted from the newest request; change this in Settings.
- Passwords, tokens, keys, codes and long random values are hidden before anything is stored: in the address, the referrer and in examples of lines that could not be read. A value without a telling name, such as `p=`, can stay readable. What an older version stored stays as it was until it expires.
- The dashboard only answers this computer, and only with its key. The key is in the file `access-key` in the data folder, which other accounts cannot read. Delete the file and restart to get a new one. `--no-key` turns this off.
- To reach the dashboard from other computers, give a password of at least 12 characters and a certificate:

      wtm --listen 0.0.0.0:8686 --password-file pw.txt --tls-cert cert.pem --tls-key key.pem

  Any user name works. `--viewer-password-file` adds a second password for people who may look but not change anything. After five wrong passwords an address has to wait, longer each time, and you get an alert. From other computers, the dashboard can only add logs and files in the folders you named at the start; add more with `--allow-folder`. When many addresses guess at once, everyone who has not signed in before has to wait a few seconds for an answer, but nobody is locked out by it.
- If a proxy in front of the dashboard adds the encryption, use `--allow-http` instead of a certificate, and name the proxy with `--dashboard-proxy 10.0.0.2`. The monitor then counts wrong passwords by visitor instead of by proxy, and marks its cookie for encrypted connections only. Only name proxies that set `X-Forwarded-For` and `X-Forwarded-Proto` themselves.
- One log file may hold at most 20 GB once unpacked; change this with `--max-import`.

**Changed in 1.6:** the rules about log problems and redefined habits can no longer be switched off, and more is reported, mostly about single attacks that were answered.

**Changed in 1.5:** the key, the length of the password, and the certificate are now required. A setup that listens on other addresses without a certificate stops with a message that says what to add.

To report a security problem, or to check a download, see [SECURITY.md](SECURITY.md).

## Run it as a service (Linux)

Edit the paths in `wtm.service`, then:

    sudo cp wtm /usr/local/bin/
    sudo cp wtm.service /etc/systemd/system/
    sudo systemctl enable --now wtm
    sudo wtm link --data /var/lib/wtm      # the link to the dashboard

## Build from source

Needs Go 1.24 or later, and no network access.

    make          # build the program and run the tests
    make test     # only the tests
    make check    # also check formatting and likely mistakes
    make dist     # from a commit: packages for Windows, macOS and Linux with their SHA-256, in dist/
    make help     # everything else

On Windows, `make.bat` has the same targets and needs nothing but Go. In PowerShell, write `.\make test` instead of `make test`.

Third-party data in the program is listed in `THIRD-PARTY.md`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Bundled third-party data has its own terms, see [THIRD-PARTY.md](THIRD-PARTY.md).
