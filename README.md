# SeeWarrior OSINT Suite


**Creator:** @outovn


**Telegram Channel:** https://t.me/SeeWarrTool


**Telegram Bot (With API):** https://t.me/SeeWarriorBor


Modular, AI-native Open-Source Intelligence (OSINT) Analyst Workbench featuring **20 categories**, **94 automated & forensic plugins**, **221 curated public OSINT site pivots**, a **recursive multi-hop Knowledge Graph with anti-homonym weighting**, **chronological OSINT timeline & cross-target overlap detection**, standalone interactive **HTML Workbench**, **Obsidian Graph Vault (`.zip`)**, **GraphML / CSV / IoC exports**, numbered `reports/<N>/` folders with unified dossiers, CLI filters (`--only-found`, `--min-confidence`, `--include-tools`, `--list-tools`, `--doctor`), and an interactive Telegram bot (`/see`, `/last`, `/help`). See [Thank.md](Thank.md) for donor OSINT repositories.

![Example 1](https://raw.githubusercontent.com/Outovn/SeeWarrior/main/examples/IMG_20261205_211519_433.jpg)
*Example 1*
```[span_1](start_span)[span_1](end_span)

### 2. `IMG_20261205_211521_046.jpg`
```markdown
![Example 2](https://raw.githubusercontent.com/Outovn/SeeWarrior/main/examples/IMG_20261205_211521_046.jpg)
*Example 2*
```[span_2](start_span)[span_2](end_span)

### 3. `IMG_20261205_211521_651.jpg`
```markdown
![Example 3](https://raw.githubusercontent.com/Outovn/SeeWarrior/main/examples/IMG_20261205_211521_651.jpg)
*Example 3*
```[span_3](start_span)[span_3](end_span)


## Quick Start
```bash
pip install -r requirements.txt
python3 main.py --doctor
python3 main.py --list-tools
python3 main.py --target example.com --pivot --depth 2 --only-found --min-confidence 60
python3 -m telegram.report_bot
```
