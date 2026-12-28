# Staff

*Vulnerability management for SentinelOne*

Staff prioritises the vulnerabilities SentinelOne finds in your own sites. It reads SentinelOne Application
Risk (vulnerable applications, their CVEs and the endpoints they run on), adds the exploitation signals that
decide urgency (CISA KEV, FIRST EPSS, CISA SSVC), sorts every CVE into a priority tier with plain reasons,
and raises alerts when something changes. It is a single program with no installer, for macOS, Windows and
Linux.

![Dashboard with demo data](docs/dashboard.png)

## Try it

Download the program for your system from **Releases**, or build it with Go 1.27.5 or later:

```
go build -o staff .
./staff -demo
```

`-demo` needs no token, makes no connections and writes nothing to disk. Its endpoints and applications are
invented. The CVEs with an exploitation signal are real public records; the others are invented and numbered
from 9000001. Open http://127.0.0.1:8088.

| Vulnerabilities | Night mode |
|---|---|
| ![Vulnerabilities](docs/vulnerabilities.png) | ![Night mode](docs/dashboard-night.png) |

## Your data

**Read only, and data stays on this machine.** Staff sends GET requests to your SentinelOne console and to
three public data hosts (`www.cisa.gov`, `epss.empiricalsecurity.com`, `cveawg.mitre.org`). Each has its own
client with a fixed host list (`guard.go`), so the token can reach no host but the console. The public hosts
learn no endpoint or application names; opening a CVE requests that CVE's record from `cveawg.mitre.org`.
No AI service or telemetry is involved.

Data leaves the machine only through the notification channels you configure: those messages contain CVEs,
applications and the names of affected servers.

The data is kept in one gzip'd JSON file in `~/.staff`, mode 0600 (on Windows the permissions of your user
profile apply). It is not encrypted.

## Set up

1. Copy `config.example.json` to `config.json` next to the program, then `chmod 600 config.json`. Set
   `sentinelone.url` and `sentinelone.site_ids` (`-list-sites` prints the IDs once the token is stored;
   until then use any number as the ID).
2. Create a SentinelOne API token with read access to Application Risk in those sites. A **Viewer** service
   user is enough. Store it in the OS credential store (macOS Keychain, Windows Credential Manager, Secret
   Service on Linux):

       ./staff -set-token sentinelone

   On a server without a keyring, use `STAFF_S1_TOKEN` in the environment.
3. Run `./staff` and open http://127.0.0.1:8088.

The first sync reads the CVE list and the endpoints of every vulnerable application, so a large estate takes
a while; the screens fill as it goes. Later syncs read the CVE lists of new or changed applications, and
endpoint lists daily or weekly.

The programs are not signed. Compare a download with `SHA256SUMS` in the release. On macOS then run
`chmod +x staff-mac && xattr -d com.apple.quarantine staff-mac`; on Windows choose More info → Run anyway.

## Configuration

`config.json` is read from `-config` or `$STAFF_CONFIG`, then the folder of the program, then `staff/` in the
user config folder. The working directory is not searched.

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8088` | Any address other machines can reach needs `api_token`. The token travels over plain HTTP, so put TLS in front. Other users of the same computer can open the console unless a token is set |
| `api_token` | none | Asked for by the page and required by the API (or `STAFF_API_TOKEN`) |
| `data_dir` | `~/.staff` | Where the data file is kept |
| `epss_alert` | `0.10` | EPSS threshold for tiers and alerts |
| `sentinelone.every_minutes` | `720` | Minutes between syncs |
| `sentinelone.critical_groups`, `critical_hosts` | none | Name globs that count as critical assets besides servers |
| `notify.console_url` | none | Address used in links; its host name is accepted when Staff is behind a reverse proxy |
| `notify.webhooks`, `notify.email` | none | Notification channels |

## Priority tiers

| Tier | Rule |
|---|---|
| **P1** | Exploited in the wild (CISA KEV, or CISA SSVC "active") **and** on a server or critical asset |
| **P2** | Exploited in the wild on any endpoint, **or** EPSS over the threshold on a server/critical asset |
| **P3** | EPSS over the threshold anywhere, **or** critical CVSS (9.0+) on a server/critical asset |
| **P4** | Everything else SentinelOne reports |

A server is an endpoint SentinelOne types as `server`; add more with `critical_groups` (group
name globs) and `critical_hosts` (endpoint name globs). The EPSS threshold is `epss_alert`
(default 10%). Each CVE lists the reasons for its tier and where it is installed. SSVC is read when
a CVE is opened.

## Screens

The **Site** selector at the right end of the top bar shows every screen for one site alone. Tiers are worked
out within that site, so a CVE on a server in London is P1 there but can be P2 for a site where it is only on
laptops. The API takes the same choice as `?scope=London` (a site name or ID).

- **Dashboard**: when SentinelOne last scanned the endpoints, P1/P2/P3 counts, KEV CVEs, endpoints and applications to patch; daily trend,
  exposure age, top applications, sites, vendors, newest KEV additions and latest alerts. Every
  tile and bar opens the filtered list.
- **Report**: an executive summary for management over the last 7, 30 or 90 days: summary in words,
  key figures with change since the start of the period, health score, trend, the products to
  update first, KEV CVEs past CISA's due date, exposure age and sites. It prints to A4; choose
  "Save as PDF" in the print dialog to get the file.
- **Vulnerabilities**: filter panel (priority, exploitation, asset, EPSS band, CVSS severity,
  site, vendor, published) with live counts, sortable columns, paging, CSV export of the view.
- **Remediation**: what to update first (filters: priority, exploitation, site, vendor). Application versions grouped into products (every Chrome
  version under "Google Chrome"), ordered by the P1/P2/P3 CVEs the update closes; expand a product
  for its vulnerable versions and endpoints; export the plan as CSV.
- **Endpoints**: one row per endpoint, with its own tiers, its vulnerable applications and OS support.
- **EOL**: software and operating systems out of vendor support, from tables built into the program.
- **Alerts** and **Data sources**.

The look is one theme, Swiss: white, black type and rules, cobalt for links (`web/swiss.css` over
`web/app.css`). The moon/sun button at the right end of the top bar switches between day and night;
until you use it, the page follows the operating system. Printing keeps the same look, always in day colours.

## Filter

`kev:true ransomware:true server:true epss:>=10% cvss:>=9 tier:1 tier:<=2 app:chrome vendor:microsoft
host:srv01 site:london endpoints:>=10 date:<30d`, plus free words. Sort by priority, EPSS, CVSS,
endpoints, KEV date or published date.

## Signals and notifications

- **Added to KEV**: one of our CVEs was added to CISA KEV.
- **EPSS over threshold**: one of our CVEs rose over `epss_alert`.
- **New exposure**: a P1/P2 CVE appeared on another application (new install or new site).
- **Resolved**: a P1/P2 CVE is no longer reported anywhere (patched or removed).

The first sync of each source is a baseline and raises nothing. Signals are on the Alerts page, as
RSS/JSON feeds, and can go to Microsoft Teams (Workflows webhook), Slack, a generic webhook (JSON,
optional HMAC in `X-Staff-Signature`) or e-mail (STARTTLS; password via `staff -set-token smtp`).
Channels send P1 and P2 by default (`max_tier`); bursts are sent as one digest.

## API

| Endpoint | |
|---|---|
| `GET /api/v1/vulns?q=&sort=&limit=&cursor=` | our CVEs, with tier counts |
| `GET /api/v1/vulns/{CVE}` | one CVE: tier, reasons, applications, endpoints, KEV, EPSS, SSVC |
| `GET /api/v1/remediation?q=&tier=&vendor=`, `/api/v1/remediation.csv` | products to update, with versions |
| `GET /api/v1/report?days=` | the executive report for the last N days (default 30) |
| `GET /api/v1/apps?q=` | application versions ordered by their most urgent CVE |
| `GET /api/v1/apps/{id}/hosts` | endpoints of one application (read from SentinelOne if needed) |
| `GET /api/v1/events?since=&kind=`, `/feed.rss`, `/feed.json` | alerts |
| `GET /api/v1/status` | sources and counts |
| `POST /api/v1/sync/{s1,kev,epss}` | sync now (header `X-Staff: 1`) |

## Build

`./build.sh` runs vet and the tests, then writes the programs for Windows, macOS and Linux (x64 and arm64)
to `dist/`. Pushing a tag such as `v1.0.0` that matches `version` in `main.go` publishes them as a release.

## Security

See [SECURITY.md](SECURITY.md). Never post a token or real vulnerability data in an issue.

## Licence

[Apache License 2.0](LICENSE). Third-party components are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

Staff is an independent project. It is not affiliated with or endorsed by SentinelOne, Inc. SentinelOne is a
trademark of SentinelOne, Inc.
