# pulse

Live at <https://pulse.captnemo.in>. Daily security scans of Indian government websites, kept in git
([git scraping](https://simonwillison.net/2020/Oct/9/git-scraping/)) and rendered as a static site on Netlify.

What it tracks per site:

- TLS 1.3, and older protocols still offered
- Post-quantum hybrid key exchange: X25519MLKEM768 and SecP256r1MLKEM768 support, which group a
  browser-like offer gets, and whether the server forces a HelloRetryRequest to reach hybrid
- Whether the site loads over IPv6 (an HTTP response, not just an AAAA record)
- eMudhra emSign Root CA G1 and emSign ECC Root CA G3 in the served chain
- HSTS, DNSSEC, CAA, and weak cipher categories (NULL, export, DES/RC4, 3DES) via testssl's cipher-list check
- Email: MX, SPF, DMARC policy, MTA-STS, TLS-RPT, and DKIM keys on common selectors (RSA under 2048 bits is flagged)
- SMTP STARTTLS on every distinct MX host (weekly, `smtp.yml`, only if the runner can reach port 25)

## Layout

```
domains/domains.csv       growing seed list (Title, URL): IGOD plus eMudhra emSign gov domains
domains/groups.tsv        regex rules mapping a host or name to a group (state, judiciary, missions, ...)
domains/hosts.tsv         generated: host, name, group (edit groups.tsv, then rerun seed.py)
domains/mirror.tsv        host, mirror URL on sarkar.icu; copied from sarkar-proxy data/mirror.tsv
results/in/gov/tn/www/    one directory per host, labels reversed
  dns.json  http.json  pqc.json  email.json
  tls-protocols.json  tls-kex.json  tls-cert.json  tls-http.json  tls-other.json
  smtp.json               only for MX hosts
  caa.json                effective CAA, CNAME-aware, only where one applies
  asn.json                network (iptoasn) and country (DB-IP) of each address; MX hosts also get why they fail
  registration.json       registration expiry (RDAP, else WHOIS), only for registrable domains outside gov.in and nic.in
scripts/                  scanner, canonicalisation and site generator
site/                     static assets copied into public/
```

Files carry no timestamps, IPs inside testssl findings or day counters, and are sorted, so a commit means
something changed. `git log -p results/in/gov/tn/www` is the history of one site.

## Scanning

`scan.yml` runs continuously on a self-hosted runner in Bengaluru (`blr1-srv`, IPv4 and IPv6), since many
government sites refuse non-Indian addresses. Each run scans the stalest hosts for 90 minutes, 20 at a
time (repo variable `SCAN_PARALLEL`), commits and exits; the hourly cron always has the next run
queued. The runner keeps a ledger of each host's last attempt in `~/.local/state/pulse/scanned.tsv`:
never-scanned hosts go first, then the oldest, shuffled within each hour so siblings on one server are
spread out. Losing the ledger only resets the order. Hosts that `gh-hosts.sh` finds open from the
GitHub vantage, IPv4-only and not behind a CDN go to `scan-gh.yml` on `ubuntu-26.04` instead, which
keeps its ledger in the Actions cache. Each host gets:

1. `dig` against 1.1.1.1 (then 8.8.8.8, 9.9.9.9 if it fails) for A, AAAA, CAA, MX, TXT and DKIM selectors
2. `curl -4` and `curl -6` for `https://` and `http://`, without following redirects
3. Four `openssl s_client -groups` probes (OpenSSL 3.5+)
4. `testssl.sh -p -S -f -h` from the 3.3dev branch, pinned by commit in the workflows

```sh
uv run --no-project scripts/discover.py    # grow domains.csv from cert SANs in results/
uv run --no-project scripts/ca_keys.py      # cache CA key algorithms (needs openssl)
uv run --no-project scripts/seed.py        # rebuild domains/hosts.tsv
git clone https://github.com/testssl/testssl.sh testssl
scripts/scan-host.sh www.tn.gov.in         # one host
scripts/scan.sh 30                         # stalest hosts for 30 minutes (0 = all)
uv run scripts/build_site.py               # render public/; site copy lives in text.yml
```

testssl.sh exits nonzero on most real scans; the scripts ignore the exit code and read the JSON.
A failed scan does not wipe good results: a DNS timeout on every resolver keeps the host's old files,
a failed testssl run keeps the old TLS files unless HTTPS was also down on the previous scan, and
findings a flaky connection broke are replaced with the last good ones for one scan.

## Site

Netlify runs `scripts/build_site.py`, which pre-renders an index with a site search,
one page per group and one per host. `scripts/checks.py` turns each host's results into pass or fail
checks at build time, so rules change without rescanning. `scripts/signals.py` turns those into good
signals (DNSSEC, HSTS, CAA, PQC) and problems (legacy TLS, weak DKIM): one list drives badges, cards and
`/check/` pages. There is no score or grade. testssl.sh's SSL Labs grade is not
used, since it only runs alongside the offensive checks (Heartbleed, ROBOT and others) and ignores PQC, IPv6 and email.
It also writes `sitemap.xml`, `robots.txt`, `data.json` and `search.json`. Pages work without JavaScript except the
home search; `filter.js` filters tables and lists. `scripts/mail.py` maps MX hosts to providers for `/meta/mail/`, and `scripts/software.py` reads Server and X-Powered-By banners for `/meta/software/` and its end-of-life table. All reading text (page intros, signal
labels and explanations, badge wording) is in `text.yml`, so copy edits need no Python.
Prose fields are Markdown; a value like `@include/about.md` pulls in a file from `include/`.
Dependencies are in `pyproject.toml`; after changing them, run
`uv lock && uv export --no-hashes --no-header --format requirements-txt > requirements.txt` for Netlify.

Scan and refresh commits carry `[skip netlify]` to save build minutes. `.github/workflows/netlify.yml`
publishes them twice a day using the build hook in the `netlify` environment's `NETLIFY_BUILD_HOOK` secret. Other pushes deploy at once.

## Runner

The runner is a rootless podman quadlet on `blr1-srv`, set up by the `blr1-srv.yml` playbook in the
nebula repo. Only `schedule` and `workflow_dispatch` trigger jobs on it. Keep "Require approval for all
outside collaborators" on for fork pull requests, since this is a public repo with a self-hosted runner.

## Not covered yet

- The india.gov.in directory hierarchy (it is a client-rendered app); groups come from domain rules
- SSH (ssh-audit could report `mlkem768x25519-sha256` support) and other ports
- X25519Kyber768Draft00, beyond what testssl.sh reports in `FS_KEMs`
