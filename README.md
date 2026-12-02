# WordPress hardening plugin for ModSecurity and OWASP CRS 4

![Integration Tests](https://github.com/myguard-labs/wordpress-hardening-plugin/actions/workflows/integration.yml/badge.svg) ![Apache/v2](https://github.com/myguard-labs/wordpress-hardening-plugin/actions/workflows/apache-modsecurity2.yml/badge.svg) ![NGINX/v3](https://github.com/myguard-labs/wordpress-hardening-plugin/actions/workflows/nginx-libmodsecurity3.yml/badge.svg) ![NGINX/Coraza](https://github.com/myguard-labs/wordpress-hardening-plugin/actions/workflows/coraza.yml/badge.svg) ![WAF Corpus](https://github.com/myguard-labs/wordpress-hardening-plugin/actions/workflows/security-corpus.yml/badge.svg)

![Defence in depth: the wordpress-hardening-plugin WAF blocks most XSS and SQL injection attacks at the edge before PHP loads, backed by php-snuffleupagus, a hardened Docker container and disciplined patching](https://deb.myguard.nl/wp-content/uploads/2026/06/wordpress-hardening-plugin-defense-in-depth.webp)

This plugin adds WordPress rules to the OWASP Core Rule Set (CRS). It only adds
blocks. It does not remove false positives that CRS raises on normal WordPress
traffic. For that, install the CRS
[wordpress-rule-exclusions-plugin](https://github.com/coreruleset/wordpress-rule-exclusions-plugin)
as well. One exception: by default, rule `9522801` switches off the four CRS PHP
leak rules (`953100`, `953101`, `953110`, `953120`) on front-end pages. Set
`exclude_response_php_leakage_on_permalinks=0` to keep them. See
[Known false positives](#known-false-positives).

The goal is to stop common WordPress attacks at the WAF, before PHP or the
database does any work. The rules leave WordPress and CRS behaviour alone.

📖 **Full guide:** [WordPress hardening plugin for ModSecurity CRS](https://deb.myguard.nl/articles/wordpress-hardening-modsecurity-plugin/)
explains every rule. It also covers the typed-parameter SQLi and XSS rules and
the rest of a layered setup: updates,
[php-snuffleupagus](https://deb.myguard.nl/articles/php-snuffleupagus/),
[ModSecurity and CRS on NGINX](https://deb.myguard.nl/articles/install-modsecurity-owasp-crs-nginx/)
and [Docker hardening](https://deb.myguard.nl/articles/docker-hardening-rootless-readonly-distroless/).

## What the plugin blocks

Each line names the toggle default and the paranoia level (PL) of the rule.
Most PL2 rules also need detection paranoia level 2 or higher. The plugin
readme probes and the author archives are the exceptions: they have no detection
gate, run at every detection level and only add PL2 score.
"Tag" means the rule logs the request but does not block it.

- `xmlrpc.php` access. Default: block. PL1.
- User enumeration: `author=N` after a `/`, `?` or `&` in the request URI, the
  bare `/wp/v2/users` list and numeric user IDs such as `/wp/v2/users/42`.
  `/wp/v2/users/me` stays open, because the block editor calls it. The bare list
  must be followed by `?` or the end of the URI, so
  `?rest_route=/wp/v2/users&context=view` is not matched. Default: block. PL1.
- Logins where the user name or password field is `admin`. Default: block. PL1.
- The `/wp-json` REST API, both paths under it and the bare `/wp-json` root.
  Default: off. PL1. Requests that use `?rest_route=` are not covered by this
  toggle.
- Direct `wp-cron.php` requests. Default: off. PL1.
- Direct requests for `.php` files, except `/wp-admin/` and the root entry
  points (`index.php`, `xmlrpc.php`, `wp-cron.php`, `wp-login.php`,
  `wp-comments-post.php`, `wp-signup.php`). PL1.
- Direct requests for WordPress files that need no public access, such as
  `wp-config*`, `wp-mail.php`, `wp-trackback.php` and `/wp-content/mu-plugins`.
  The list is in `plugins/wordpress-hardening-files.data`. PL1.
- Scripts for other interpreters: `.pl`, `.cgi`, `.py`, `.sh`, `.lua`, `.asp`,
  `.aspx`. PL2.
- HTML, SWF and Lua files under `/wp-content/uploads/`. PL1.
- Sensitive file types such as `.db`, `.orig`, `.sql`, `.log`, `.ini` and
  `.git`. PL1.
- The theme and plugin editors in `wp-admin`. Default: block. PL1.
- Backup folders and archive files. Default: block. PL1.
- Compressed database dumps (`.sql.gz`, `.sql.bz2`, `.sql.zip`), plus
  `.dump.sql` and `mysqldump*.sql`. Default: block. PL1.
- Directory traversal under `/wp-content/uploads/`, in the path or in a query
  string value. Default: block. PL1.
- Null bytes in the URI, parameter names and values, and the raw request body.
  Default: block. PL2.
- Known scanner user agents such as nikto, sqlmap and wpscan. Default: off. PL2.
  **SEO note:** the list also names SEO crawlers (AhrefsBot, SemrushBot, MJ12bot,
  DotBot, rogerbot, PetalBot). Turning this on hides your site from those
  services. Googlebot, Bingbot and social preview bots are not on the list.
- XDebug and `phpinfo` debug probes. Default: block. PL1.
- Code injection in the `log` and `pwd` parameters of `wp-login.php`, in GET and
  POST requests alike. Default: block. PL1.
- `wp-admin/upgrade.php` and `wp-admin/wp-activate.php`. Default: block. PL2.
  WordPress ships `wp-activate.php` at the site root, not in `wp-admin`. The
  core `/wp-activate.php` is blocked through
  `plugins/wordpress-hardening-files.data`, not by this rule.
- Login rate limiting for `wp-login.php` (separate file, Apache only). See
  [IP-based rate limiting](#ip-based-rate-limiting-opt-in-apache-only). PL1.
- A country allow-list for `wp-login.php`. Default: off. PL1.
- An IP reputation blocklist for all requests (optional IP file). Default: off.
  PL1.
- Trusted-proxy pinning for `X-Forwarded-For` (optional IP file). On, with no
  proxies listed. PL1.
- Client IP resolution for IPv4 and IPv6, and an exemption for private networks
  (optional IP file).
- Response headers that disclose versions: `X-Pingback`, `X-Powered-By` (only
  when its value names WordPress or PHP) and the REST
  `Link: rel="https://api.w.org/"` header. ModSecurity cannot remove them,
  so strip them at the proxy, for example
  `proxy_hide_header X-Pingback; proxy_hide_header X-Powered-By; more_clear_headers "Link";`.
  Default: tag. PL1.
- Info-leak paths, blocked in phase 1: `readme.html`, `license.txt`,
  `.user.ini`, `wp-admin/install.php`, `wp-admin/setup-config.php`,
  `wp-includes/wlwmanifest.xml` and `wp-content/debug.log`. Default: block.
  PL1. A trailing path such as `readme.html/extra` matches too. That matters on
  origins that accept PATH_INFO, such as
  [Apache with `AcceptPathInfo On`](https://httpd.apache.org/docs/2.4/mod/core.html#acceptpathinfo).
  The rule decodes the raw path once. Double-encoded names do not match.
- The CVE-2018-6389 denial of service: a long `load` list on
  `wp-admin/load-scripts.php` and `load-styles.php`. Default: block. PL1.
- Version control and dotfile probes: `.env`, `.git/`, `.svn/`, `.hg/`,
  `.bzr/`, `.htpasswd`, `.DS_Store`. Default: block. PL1.
- `wp-config` backups in the web root, such as `.bak`, `.save`, `.old`, `.new`,
  `.orig`, `.dist`, `.sample`, `.copy`, `~` and numbered copies (`.1`, `.2`).
  Default: block. PL1.
- Plugin and theme `readme.txt`, `readme.md`, `changelog.txt` and
  `license.txt`, which reveal versions. Default: off. PL2 score only.
- PHP stream wrappers in parameter names, values or the URI: `php://`,
  `data://`, `expect://`, `file://`, `phar://`, `glob://`, `zip://`,
  `compress.zlib://`, `compress.bzip2://`. Default: block. PL1.
- Exploits for known plugin flaws: SureTriggers/OttoKit (CVE-2025-3102,
  CVE-2025-27007) and Bricks Builder (CVE-2024-25600). Default: block. PL1.
- Methods other than GET, POST, HEAD and OPTIONS on `/wp-admin/`,
  `/wp-login.php`, `/xmlrpc.php` and `/wp-cron.php`. `/wp-json` is not covered,
  because REST writes use PUT, PATCH and DELETE. Default: block. PL1.
- Old exploit probes that scanners still send: Revolution Slider, TimThumb,
  WP Symposium, the MailPoet `wysija` captcha, the wp-file-manager connector and
  Duplicator installer files. Default: block. PL1.
- BREACH and CRIME exposure: the rule tags requests to `/wp-admin/`,
  `/wp-login.php` and `/wp-json/`. It cannot turn off compression. Do that at the
  proxy for those locations, for example `proxy_set_header Accept-Encoding "";`
  with `gzip off;` and `brotli off;`. Default: tag. PL1.
- Public `/author/<slug>/` archive pages. Default: off. PL2 score only.
- `ORDER BY` injection. `order=` must be `asc`, `desc` or empty. `orderby=`
  must be a bare column name or a column list (such as `title menu_order` or
  `a,b`) with no SQL metacharacters or keywords. PL2 adds a strict character
  allow-list. Default: block. PL1.
- Non-integer values in WordPress core's numeric query variables: `p`,
  `page_id`, `attachment_id`, `m`, `w`, `year`, `monthnum`, `day`, `hour`,
  `minute`, `paged`, `cpage`. GET only. `cat` and `author` are left out, because
  they accept lists and negative IDs. Default: block. PL1.
- Non-integer values in common plugin ID parameters: `id`, `post_id`,
  `user_id`, `term_id`, `parent_id`, `comment_id`. GET only. Some plugins use
  these names for other values, so this is off. Default: off. PL2.

> **Why the typed-parameter rules exist:** CRS already runs libinjection
> (`@detectSQLi`, `@detectXSS`) on every argument at PL1. These rules do not
> repeat that. They check what a WordPress parameter is allowed to contain. Many
> recent WordPress plugin SQLi and XSS bugs pass through exactly those
> parameters.

## Optional IP rules

Client IP resolution, `X-Forwarded-For` trust, the private-client exemption and
IP reputation all live in **`plugins/wordpress-hardening-ip.conf`**. Its name
does not match the CRS loader patterns (`*-config.conf`, `*-before.conf`,
`*-after.conf`), so copying it into the plugins folder does not load it. You
must include it yourself. Without it, the base plugin still runs, and the
endpoint rules apply to private clients too.

**Upgrading:** include the IP file to keep the private-IP exemptions and the
reputation blocklist. Put all operator overrides before it:

```apache
Include /path/to/plugins/*-config.conf
# Operator overrides, including an optional plugin disable flag, go here.
Include /path/to/plugins/wordpress-hardening-ip.conf
Include /path/to/plugins/*-before.conf
# Optional Apache login limiter (requires the IP file above):
# Include /path/to/plugins/wordpress-hardening-ratelimit.conf
Include /path/to/crs/rules/*.conf
Include /path/to/plugins/*-after.conf
```

With a managed CRS loader, include the IP file once, after the config files and
before the before-files. Deploy its reputation and trusted-proxy `.data` files
next to it. The plugin disable flag also turns off the IP rules, in both
request phases.

The GeoIP check lives in the base file and works without the IP file. Its
private-client exemption needs the IP file. Login rate limiting lives in its
own file and needs the IP file for its counter key and its private-client
exemption. Coraza can load the IP file but not the rate-limit file.

## Private-network exemption

The `xmlrpc.php`, `wp-json` and `wp-cron.php` rules, user enumeration, the login
rate limit, the GeoIP gate and the IP reputation blocklist all use one client
IP and one "is this a private IP?" answer. So every rule sees the same
identity.

With the optional IP file loaded, these ranges count as private:

- `127.0.0.0/8` (IPv4 loopback)
- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918)
- `::1` (IPv6 loopback)
- `fc00::/7` (IPv6 unique local addresses, RFC 4193)
- IPv4-mapped IPv6 forms of the private IPv4 ranges above, such as
  `::ffff:10.0.0.1`

This lets internal systems such as cron jobs, monitoring and load balancers
reach those endpoints. A private peer that sends an untrusted or malformed
`X-Forwarded-For` header loses the exemption.

### Client IP resolution

With `wordpress-hardening-ip.conf` loaded, phase 1 sets `tx.wphard.client_ip`:

1. Start with `REMOTE_ADDR`, the peer that opened the connection.
2. If `X-Forwarded-For` is present **and trusted** (see
   [Trusted-proxy pinning](#trusted-proxy-pinning)), use its leftmost address.
   IPv4 and IPv6 both work. Malformed values such as `1.2.3.4junk` are
   rejected.

### Trusted-proxy pinning

By default the IP rules ignore `X-Forwarded-For` and use `REMOTE_ADDR`. Pinning
is on and the shipped proxy list is empty. So a direct client cannot claim a
private address to get the exemption.

Behind a reverse proxy, list your immediate upstream proxies in
`plugins/wordpress-hardening-trusted-proxies.data`, as CIDRs seen in
`REMOTE_ADDR`. Include private proxy addresses. Those proxies **must overwrite**
any `X-Forwarded-For` the client sends, because the resolver trusts the
leftmost address. The plugin honours the header only when `REMOTE_ADDR` is on
the list. Every other peer still counts as `REMOTE_ADDR`.

If the header is present but the peer is not listed, or the first address does
not parse, the peer's private address grants no exemption. The other checks
still use `REMOTE_ADDR`. Direct private clients without the header keep their
exemption. So do listed proxies whose first address parses as private.

**Upgrading:** if you relied on the old unconditional trust, fill in this list.
Keep `tx.wphard.trusted_proxies_enabled=1` (the default). Setting it to `0`
restores unconditional trust, which is unsafe on a server that clients can
reach directly. If the web server rewrites `REMOTE_ADDR` itself, secure that
trust boundary there as well.

> **Scope:** the exemption covers the `xmlrpc.php` rule (`9522102`), REST routes
> under `/wp-json/` (`9522107`), `wp-cron.php` (`9522111`), user enumeration
> (`9522104`), the GeoIP gate, the IP reputation blocklist and login rate
> limiting. The bare `/wp-json` root rule (`9522207`) still applies to private
> clients. All other rules apply to every client, whatever its address.
> They look for request shapes that no legitimate caller sends.

## Configuration

The base rules use the defaults listed above. The IP features need the explicit
include. To change a default, uncomment the matching `SecAction` line in
`plugins/wordpress-hardening-config.conf`. The exception is `block_xmlrpc`:
setting it to 0 does not turn the xmlrpc block off, because rule `9522101` tests
whether the variable exists and rule `9522012` always sets it. Public XML-RPC
requests are still scored.

`block_load_scripts_dos` adds up the decoded `load` and `load[...]` values sent
to `wp-admin/load-scripts.php` and `load-styles.php`. Rule `9522112` blocks a
total of 80 bytes or more. The limit rises to 1024 bytes when every key is
exactly `load[chunk_N]` (a numeric index) and every value is 128 bytes or less.
Mixed keys, oversized chunks, leading spaces and suffixes such as `load[a]x`
keep the 80-byte limit. Repeated parameters count toward the total.

**`block_admin_login`** blocks a `wp-login.php` request when the `log` (user name) or `pwd`
(password) field is `admin`, in any case and ignoring surrounding spaces. It
does not block administrator accounts in general. A site is only affected when
someone logs in as `admin` or uses `admin` as a password.

## IP-Based Rate Limiting (opt-in, Apache only)

Login rate limiting for `wp-login.php` ships in its own file,
**`plugins/wordpress-hardening-ratelimit.conf`**. The standard CRS loader does
not pick it up. To use it, include `wordpress-hardening-ip.conf` before the main
rules, then add this line after the plugin before-files:

```apache
Include /path/to/plugins/wordpress-hardening-ratelimit.conf
```

**How it works:**

- Every POST to `/wp-login.php` counts, per resolved client IP. The WAF cannot
  see whether the login worked, so successful logins count too.
- The POST that reaches the limit gets **HTTP 429 Too Many Requests**
  (RFC 6585, section 4). With the default of 5, the fifth POST is refused.
- Each POST restarts the 60-second timer. A client that keeps trying stays
  blocked until it has been quiet for 60 seconds.
- Private clients are never counted (see
  [Private-network exemption](#private-network-exemption)).
- The counter runs silently. Only blocked requests are logged.
- A blocked request sets the environment variable `wphard_retry_after=60`. The
  response carries `Retry-After: 60` only if you add the Apache directive below.

> **⚠️ Engine support:** the limiter needs persistent collections
> (`initcol:ip=...` and `IP:` variables). CI tests the
> limiter on **Apache with mod_security2** only, so treat that as the only
> supported setup. **libmodsecurity3**, the engine behind nginx and Angie, can
> load the file, but the limiter is untested there and persistent collections
> are unreliable, so the limit may never trigger. **Coraza v3** has no persistent collections and refuses
> to load the file. That is why the rules live in a separate file. On
> libmodsecurity3 or Coraza, use your web server's own limiter (for example
> nginx or Angie `limit_req`) or fail2ban for `/wp-login.php`.
>
> **⚠️ Disk growth:** `initcol:ip=%{tx.wphard.client_ip}` creates one SDBM record per
> client IP under `SecDataDir`. Expiring `ip.login_attempts` after 60 seconds
> does not delete that record in the tested Apache setup. A test found all 20
> records still present after `SecCollectionTimeout 3` had passed, and a new
> client raised the count to 21. The plugin does not set
> `SecCollectionTimeout`, and setting it does not stop the files from growing
> when clients never return. A server that faces the internet can see many
> source addresses, especially over IPv6. Turning off proxy pinning also lets
> clients forge new keys. So:
>
> 1. Prefer a web server or edge limiter with bounded storage for login traffic
>    from the internet.
> 2. If you use this file, keep
>    [trusted-proxy pinning](#trusted-proxy-pinning) on, watch the size of
>    `SecDataDir`, and plan a size limit and a clean-up routine. Rotate the SDBM
>    files only while Apache is stopped. That resets all counters.
> 3. Set `SecCollectionTimeout` in the engine config for logical expiry. It does
>    not reclaim SDBM disk space.

**Defaults when the file is included:**

- Rate limiting on (`ratelimit_login_enabled`)
- **5 POSTs** per client IP (`ratelimit_login_attempts`)
- **60-second** window, fixed

**To change them**, uncomment one of these in
`plugins/wordpress-hardening-config.conf`:

```apache
# Lower the limit to 3 POSTs (the window stays 60 seconds)
#SecAction "id:9522049,phase:1,nolog,pass,t:none,setvar:'tx.wphard.ratelimit_login_attempts=3'"

# Turn rate limiting off
#SecAction "id:9522048,phase:1,nolog,pass,t:none,setvar:'tx.wphard.ratelimit_login_enabled=0'"
```

> **Why the window is fixed:** `expirevar` does not expand macros in its
> timeout, so a window variable would have no effect. Only the attempt limit
> can change.

### `Retry-After` response header (optional)

Rule `9522412` runs `setenv:wphard_retry_after=60` when it answers with 429. It
does not add a response header itself. Add this Apache directive to send
`Retry-After: 60` with the 429. Without it, the header is absent.

```apache
Header always set Retry-After "%{wphard_retry_after}e" env=wphard_retry_after
```

## GeoIP login control for wp-login.php

This feature blocks `wp-login.php` for clients from countries that are not on
your list. The WAF needs no GeoIP database. Your proxy sets a country header and
ModSecurity reads it. It works with the base plugin. Add the optional IP file to
keep the private-client exemption.

**How it works:**

- Your proxy (Cloudflare, nginx with `ngx_http_geoip2_module`, HAProxy) sets
  `CF-IPCountry` or `X-GeoIP-Country` to the client's two-letter ISO 3166-1
  code. `CF-IPCountry` wins when both are present.
- A request without a two-letter country header passes (fail-open). Cloudflare
  sends `T1` for Tor, which is not two letters, so Tor clients pass. Cloudflare's
  `XX` (unknown country) is blocked unless you list it. An empty country list
  blocks every non-private client that sends a valid two-letter header.
- The gate applies to any method on `wp-login.php`, not only POST.
- Private clients are exempt when the IP file is loaded and the request has no
  `X-Forwarded-For`, or the header comes from a trusted proxy and its first
  address is private.
- Allowed countries go in `plugins/wordpress-hardening-login-countries.data`, one
  per line.

**Default:** off (`geoip_login_enabled=0`).

> **Security note:** the rules trust the country header without checks. Turn
> this on only behind a proxy that sets the header and removes any value the
> client sends.

**To turn it on:**

1. Uncomment this line in `plugins/wordpress-hardening-config.conf`:

   ```apache
   SecAction "id:9522902,phase:1,nolog,pass,t:none,setvar:'tx.wphard.geoip_login_enabled=1'"
   ```

2. Add the country codes you allow to
   `plugins/wordpress-hardening-login-countries.data`, one per line. Case does
   not matter: the rules lowercase the header and `@pmFromFile` ignores case.

   ```
   nl
   de
   gb
   ```

## IP reputation blocklist

This needs the [optional IP rules](#optional-ip-rules) and the enable flag
below.

It blocks **every request**, not only logins, from the addresses in
`plugins/wordpress-hardening-ip-reputation.data`. The file takes single IPs and
CIDR ranges. There is no external API or database. You fill the file from
threat feeds or your own data.

**How it works:**

- It checks the shared client IP, `tx.wphard.client_ip` (see
  [Client IP resolution](#client-ip-resolution)).
- It uses `@ipMatchFromFile`, which supports IPv4, IPv6 and CIDR notation.
- Private clients are exempt when the request has no `X-Forwarded-For`, or the
  header comes from a trusted proxy and its first address is private.
- It applies to every URI.

**Defaults:**

- Off (`ip_reputation_enabled=0`).
- The data file ships with `192.0.2.0/24`, the RFC 5737 documentation range
  that CI uses. Replace it with real entries.

> **Security note:** keep [trusted-proxy pinning](#trusted-proxy-pinning) on.
> List only proxies that overwrite `X-Forwarded-For`, so clients cannot dodge
> the blocklist with a forged header.

**To turn it on:**

1. Uncomment this line in `plugins/wordpress-hardening-config.conf`:

   ```apache
   SecAction "id:9522053,phase:1,nolog,pass,t:none,setvar:'tx.wphard.ip_reputation_enabled=1'"
   ```

2. Add known bad IPs and CIDRs to
   `plugins/wordpress-hardening-ip-reputation.data`, one per line:

   ```
   198.51.100.0/24
   203.0.113.5
   2001:db8::/32
   ```

**Threat feeds you can use:**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop.txt), the "Don't Route Or Peer" list
- [Emerging Threats](https://rules.emergingthreats.net/fwrules/) compromised-host lists
- [FireHOL Level 1](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset), an aggregated feed

## Rule ID map

The plugin owns the range **9522000-9522999**.

| Range | Purpose |
|---|---|
| `9522010` | Plugin disable example (config file) |
| `9522011`-`9522059`, `9522902`-`9522970` | Override examples in the config file, all commented out |
| `9522012`-`9522046`, `9522071`-`9522084` | Default values (before-file) |
| `9522047`, `9522050`, `9522060`-`9522070` | Optional IP file: defaults, client IP resolver, disable guards |
| `9522098`-`9522099` | Plugin enable default and kill switch. `9522099` removes every other rule in the range. |
| `9522100`-`9522133` | Endpoint and path rules (xmlrpc, user enumeration, REST API, `admin` login, wp-cron, info leaks, load-scripts DoS, dotfiles, `wp-config` backups, readme probes, PHP wrappers, plugin CVEs, methods, old exploits, BREACH tag, author archives) and their helpers |
| `9522150`-`9522156` | Private-client skips |
| `9522198`-`9522208` | Static asset fast path, direct PHP, protected files, uploads, sensitive files, `/wp-json` root |
| `9522300`-`9522320` | Editors, backups, database dumps, upload traversal, null bytes, scanners, debug probes, login injection, dangerous admin pages |
| `9522330`-`9522334` | Typed parameters (`order`/`orderby`, numeric query variables, plugin ID parameters) |
| `9522400`-`9522414` | Login rate limit (separate file) |
| `9522500`-`9522510` | GeoIP header and login gate |
| `9522600`-`9522604` | IP reputation (optional IP file) |
| `9522700`-`9522703` | Version-disclosure response headers |
| `9522800`-`9522801` | CRS 953 PHP-leak exemption on permalinks |

## Planned

- Rate limits for other endpoints (wp-admin, xmlrpc and others)
- A `Retry-After` header without the web server directive

## Requirements

- CRS 4.0 or newer
- ModSecurity v2, libmodsecurity3 or Coraza. CI runs Apache with ModSecurity
  v2, nginx with libmodsecurity3, and Coraza.

## Install

Follow the CRS guide:
[How to install a plugin](https://coreruleset.org/docs/4-about-plugins/4-1-plugins/#how-to-install-a-plugin).

## Turn the plugin off

Uncomment rule `9522010` in `plugins/wordpress-hardening-config.conf`, or remove
the includes for this plugin.

## Known false positives

These are the known false positives. The plugin handles all of them except the
CRS rule `950140`, which needs a host-scoped exclusion. A check of production
traffic on `deb.myguard.nl` on 2026-05-22 found that the other plugin hits in
that window were scanners and probes: 138 for `9522202`, 66 for `9522206`, 24
for `9522200` and 3 for `9522104`.

**`9522104` on `/wp-json/wp/v2/users/me`** (handled)
The block editor and the `/wp-admin/` screens call `/users/me`, with or without
`?context=edit&_locale=user`, to load the current user. It returns only the
logged-in user, so it is not enumeration. The rule matches only `author=N`
after a `/`, `?` or `&` in the request URI, the bare `/wp/v2/users` list and
numeric IDs such as `/wp/v2/users/42`. The bare list matches only when `?` or
the end of the URI follows it, so `?rest_route=/wp/v2/users&context=view` is not
matched. No action needed.

**`9522104` from internal admin tools** (handled with the IP file)
Rule `9522156` skips user enumeration for private clients, like the xmlrpc,
REST API and wp-cron rules. Load `wordpress-hardening-ip.conf` and, behind a
proxy, list it in the trusted-proxy file.

**`9522202` on article URLs that look like file names** (handled)
Rule `9522202` lets these exact paths through: `/blog/wp-config-guide`,
`/nginx.conf-tutorial` and `/wp-content/mu-plugins-info`, each with or without
a trailing slash. The slash variants let
WordPress
[canonical redirects](https://developer.wordpress.org/reference/functions/redirect_canonical/)
work. Nested paths and longer names are still blocked. `/wp-config-staging.php`
is not a handled request: rule `9522200` still scores that PHP path.

**CRS `953100`, `953101`, `953110` and `953120` on tutorial posts** (handled)
These CRS rules scan the response for PHP function names, PHP error text and
`<?php` tags. Posts that show PHP code in `<pre>` or `<code>` blocks add
outbound anomaly score until `959100` blocks the page at the default outbound
threshold of 4. Readers then get an error instead of the post. The audit found
93 such blocks on tutorial posts, mostly from `953100`. Rule `9522801` removes
the four rules for front-end pages only: every path except `/wp-admin/`,
`/wp-login.php`, `/wp-json/`, `?rest_route=`, `/xmlrpc.php`, `/wp-cron.php`,
`/wp-content/` and `/wp-includes/`. It is on by default. To keep the CRS rules
everywhere, set `tx.wphard.exclude_response_php_leakage_on_permalinks=0`
(example `9522057` in the config file). The exemption applies to every host. On
a server that mixes a blog with other apps, scope it per host.

**CRS `950140` on posts with shell scripts** (not handled by this plugin)
`950140` flags a response that contains `#!/` at the start of a line as leaked
CGI source. libmodsecurity3 (nginx, Angie) matches `^` at every line, so a
`<pre>` block that starts with `#!/bin/bash` triggers it on every view of that
post. ModSecurity v2 and Coraza match only when the whole response starts with
`#!`.
Remove `950140` for the affected host only, never globally. Pick an unused rule
ID:

```apache
SecRule REQUEST_HEADERS:Host "@streq blog.example.com" \
    "id:<your-id>,phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleRemoveById=950140"
```

## Reporting false positives

If you hit a false positive that this plugin does not handle, open an issue or a
pull request. In an issue, please include:

1. Your CRS version
2. Your ModSecurity or Coraza version
3. The ModSecurity audit log entries
4. The request that caused it
