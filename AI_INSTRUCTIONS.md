# AI Agent Architecture & Extension Guide

## Directory Map ("What Goes Where")
| Path | Purpose | How AI Uses It |
| :--- | :--- | :--- |
| `AGENT_BOOTSTRAP.md` | Primary AI startup workflow | Follow phases 1–3 when initialized |
| `rules.md` | Hard security boundaries | Mandatory; never override |
| `main.py` | CLI & Analyst Workbench | Supports `--target`, `--batch-file`, `--wizard`, `--pivot`, `--depth`, `--include-tools`, `--exclude-tools`, `--only-found`, `--min-confidence`, `--format`, `--list-tools`, `--doctor`, `--offline` |
| `core/confidence.py` | Validity probability & tech status | Scores parameters (`0-100%`) and classifies `found` / `not_found` / `antibot` / `timeout` / `source_error` |
| `core/job_tracker.py` | Async job state for `/see` | Tracks completed vs. pending tools in real time |
| `core/input_parser.py` | Multi-line target parser | Parses EN/RU labeled blocks (`person`, `social`, `crypto`, etc.) |
| `core/orchestrator.py` | Recursive multi-hop pivot engine | Executes plugins (`max_depth=2`), enforces homonym depth-brake, saves `reports/<N>/` + unified bundle |
| `core/intelligence.py` | Knowledge graph & synthesis | Corroborates facts, separates confirmed vs. homonym links, builds chronological timeline, overlaps & IoC bundle |
| `core/correlator.py` | Cross-entity pivot & anti-homonym | Extracts pivots with confirmation tiers & popularity/short-handle/anchor penalties |
| `core/exporters.py` | Maltego/Gephi/SIEM exporters | Exports `unified_graph.graphml`, `entities.csv`, `edges.csv`, and `iocs.txt` |
| `core/entity_extractor.py` | Raw text entity scraper | Extracts emails, IPs, domains, URLs, `@handles`, phones, crypto, CVEs, ASNs, GA/GTM IDs |
| `core/http_client.py` | Thread-safe HTTP & DoH helper | Retries, bounded reads, Google DoH resolution |
| `core/tls_parser.py` | Pure-Python ASN.1 DER X.509 parser | Decodes TLS Subject, Issuer, SANs, Serial, SHA-256 even with `CERT_NONE` |
| `core/report_html.py` | Visual HTML dossier builder | Standalone dark-mode report with interactive SVG Knowledge Graph & search |
| `core/obsidian_export.py` | Obsidian Vault `.zip` builder | Exports interconnected `[[WikiLinks]]` notes + `.obsidian/graph.json` |
| `core/sanitizer.py` | Prompt-injection & secret filter | Sanitizes all untrusted external responses (EN/RU directives & secrets) |
| `Thank.md` | Donor OSINT project credits | Credits SpiderFoot, Maigret, theHarvester, OSINTool, OSXNT, OSINTTools, etc. |
| `tools/base.py` | `BaseOSINTTool` & `ToolRegistry` | Auto-discovers `.py` plugins in `tools/<category>/` |
| `tools/ip/` | 15 IP/RDAP/BGP-180d-History/IXP/RPKI/ISC/InternetDB/OTX/ThreatFox/SSLBL/TLS plugins | Run on IPv4/IPv6 targets |
| `tools/username/` | 14 Username/GitHub-Commit-Emails/SSH-Avatar-FP/Maigret-Tagged/Linktree/npm/GitLab plugins | Run on handles/usernames |
| `tools/number/` | 5 E.164/VoIP/Timezone/Permutations/Dork plugins | Run on phone numbers |
| `tools/domain/` | 19 DoH/DNSSEC/DANE/MTA-STS/SRV/crt.sh/JS-Buckets-Maps/Typosquat/Feeds/LeakIX plugins | Run on domains |
| `tools/email/` | 8 Syntax/Gravatar/OpenPGP/Proton-HKP/GitHub-Commits/npm/HudsonRock/MX-SPF-DKIM plugins | Run on email addresses |
| `tools/social/` | 3 Platform pivot, deep `t.me/s/` & Bluesky/Mastodon/Reddit/YouTube/TikTok plugins | Run on social handles |
| `tools/person/` | 1 Transliteration, Interpol, OpenSanctions, OCCRP Aleph, Wikidata, ORCID & court pivots | Run on full names |
| `tools/crypto/` | 6 Classifier, multi-chain L1/L2 (ETH/Base/Arb/OP/Poly/TRON/TON/SOL), tx-flow & BTC CIOH | Run on crypto addresses |
| `tools/file/` | 3 Pure-Python EXIF/GPS/Sun-angle/XMP, PDF/OOXML, Shannon entropy & carving | Run on local file paths |
| `tools/gps/` | 2 Reverse-geo, GeoHash/Maidenhead/UTM, 24h solar curve, Overpass infra & NASA FIRMS | Run on `lat,lon` coordinates |
| `tools/hash/` | 2 Hash classifier + MalwareBazaar/ThreatFox/CIRCL NSRL live lookups | Run on MD5/SHA1/SHA256 |
| `tools/url/` | 3 URL anatomy + live redirect tracer, IDN homograph, OpenPhish, ThreatFox & urlscan | Run on HTTP(S) URLs |
| `tools/company/` | 4 GLEIF Level 1/2 LEI, Wikidata, OpenSanctions, OCCRP Aleph, SEC EDGAR & `crt.sh/?O=` | Run on company names |
| `tools/flight/`, `vessel/`, `vin/`, `asn/`, `cve/`, `bin/`, `mac/` | Specialized OSINT plugins (OpenSky + hexdb.io, 50+ MID MMSI/GFW, NHTSA VIN, PeeringDB/RIPE ASN, NVD + CISA KEV + EPSS CVE, BIN, MAC OUI) | Run on corresponding identifiers |
| `sites/*.txt` | 221 curated public OSINT URLs across 21 files | Loaded automatically via `tools/site_loader.py` |
| `telegram/report_bot.py` | Interactive owner-only Telegram bot | Accepts targets, handles `/see`, delivers HTML + Obsidian `.zip` vault |
| `telegram/userbot.py` | Channel monitor (`OFEosint/36`) | Prepends `@` to bot handles & sanitizes replies |
| `reports/` | Output folder (`reports/<N>/`) | Sequential numbered run folders with individual + `unified_dossier.*`, `unified_obsidian_vault.zip`, GraphML, CSV & `iocs.txt` |

## Adding Custom Tools or Sites
- **New Python tool:** Drop a `.py` file in `tools/<category>/` subclassing `BaseOSINTTool`. `ToolRegistry.discover()` loads it automatically.
- **New OSINT site:** Append a URL template (with `{target}`) to `sites/<category>.txt`.
