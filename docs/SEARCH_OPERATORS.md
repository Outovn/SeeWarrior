# Search Engine Operators Reference (SeeWarrior)

Use these standard operators across Google, Bing, Yandex, Shodan, and ZoomEye for lawful public OSINT:

| Engine | Operator | Purpose | Example |
| :--- | :--- | :--- | :--- |
| Google | `"phrase"` | Exact phrase match | `"John Doe"` |
| Google | `-term` | Exclude term or domain | `site:example.com -www` |
| Google | `+term` / `*` / `a..b` | Force term / wildcard / numeric range | `"John * Doe" 2020..2026` |
| Google | `OR` / `\|` | Logical OR | `(telegram \| tiktok)` |
| Google | `site:` | Restrict to domain/host | `site:github.com` |
| Google | `filetype:` / `ext:` | Match file extension | `filetype:pdf` |
| Google | `intitle:` / `inurl:` / `intext:` | Match title, URL path, or body | `inurl:admin intitle:login` |
| Google | `cache:` / `related:` | Cached snapshot / similar domains | `related:example.com` |
| Bing | `contains:` | Pages linking to file type | `site:example.com contains:pdf` |
| Bing | `feed:` | Find RSS/Atom feeds | `feed:example.com` |
| Yandex | `mime:` | Match MIME / file type | `host:example.com mime:pdf` |
| Yandex | `host:` / `rhost:` | Specific host / reverse-host subdomain tree | `rhost:com.example.*` |
| Shodan | `hostname:` / `org:` / `ssl:` | Passive internet asset discovery | `hostname:example.com` |
| ZoomEye | `device:` / `site:` | Public device & service banner search | `device:webcam` |
| LeakIX | `domain:` / `host:` | Publicly exposed service & leak index | `https://leakix.net/domain/example.com` |
