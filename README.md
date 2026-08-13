# SteamIntel

An open source intelligence (OSINT) tool written in **Python** that collects and analyzes
public information from Steam accounts.

It combines the best ideas from existing open source projects (see Sources below):
profile info, friends and close-friends analysis, alias history, Community Ban List checks,
geo triangulation, game library and playtime, a heuristic risk score, and Discord webhook
delivery.

> **For educational purposes only.** Everything the tool reports is data the account owner
> made public. All findings require manual verification. Respect Valve's rate limits.

---

## Author

**Une Sys** — OSINT / security researcher

- Website: <https://une-sys.netlify.app/>
- GitHub: <https://github.com/Une-Sys>
- Telegram: [@unezelsys](https://t.me/unezelsys)

---

## Features

| Module | Description |
|---|---|
| `identifiers` | Convert between SteamID64 / SteamID2 / SteamID3 / AccountID / custom URL |
| `profile` | Name, real name, country, level, account creation date, status, avatar |
| `bans` | VAC bans, game bans, economy bans, trade ban state, limited account |
| `friends` | Friend list + close friends ranked by mutual connections |
| `compare` | Mutual friends between two accounts |
| `aliases` | Previous nickname history with dates |
| `cbl` | Community Ban List status |
| `steamrep` | Offline check against the local SteamRep banned/caution CSV (auto-loaded if `SteamRep_Profiles_BannedCaution_*.csv` sits in the tool folder; included in Full Recon and the risk score) |
| `location` | Probable location via friend-location triangulation |
| `games` | Game library and playtime |
| `risk` | Heuristic suspicion score 0-100 |
| `webhook` | Send every report to a Discord webhook as a formatted embed (color-coded by risk) |
| reports | TXT console report, JSON data, standalone HTML report |

---

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Interactive menu (no commands needed)

The tool opens its interactive menu by default — just launch it:

```bash
steamintel.bat                # transparent CMD window + menu
steamintel.bat 76561198000000000   # transparent CMD window + preset target
python steamintel.py          # menu without the transparent window
```

- No command-line arguments are required; `steamintel.py` without arguments starts the menu.
- `steamintel.ps1` applies window transparency (alpha 235/255 by default; override with
  the `STEAMINTEL_ALPHA` env var, e.g. `set STEAMINTEL_ALPHA=200`).
- Professional menu: splash banner, double-line header, status bar (target + API key +
  data source + report formats), grouped sections (RECON / OPTIONS), and a simple
  numbered prompt — type `9`, `09`, or `13` and press Enter.
- The status bar shows the target's current nickname when available (via SteamReveal).

### Command line

```bash
# Full recon (default): profile + friends + aliases + CBL + location
python steamintel.py 76561198000000000

# SteamRep local list check (no network needed)
python steamintel.py 76561193715616988 --steamrep

# Custom URL
python steamintel.py https://steamcommunity.com/id/gesen2egee

# Everything including games, with HTML + JSON reports
python steamintel.py gesen2egee --all --html --json --out reports

# Mutual friends between two accounts
python steamintel.py 76561198000000000 --compare 76561198111111111 --friends

# Deep close-friend analysis (expands top 30 friends and counts real mutuals)
python steamintel.py ID64 --friends --deep 30

# Instant geo location via SteamReveal (no API key)
python steamintel.py ID64 --reveal --location

# Full recon using the SteamReveal source + reports
python steamintel.py fallencs --reveal --all --json --html
```

### API key

The following modules work **without a key**: profile, aliases, CBL, geo location,
risk score, and **`--reveal`** (close friends + location via the public SteamReveal API).

Steam removed the public XML endpoints for friend/game lists, so Full Recon's
`--friends`, `--games`, `--compare` and `--deep` **require a free API key** (or use
SteamReveal as an alternative friends source — enabled by default in the menu):

1. Get a free key at: `https://steamcommunity.com/dev/apikey`
2. Save it in `config/key.txt` (or set the `STEAM_API_KEY` environment variable)

---

## Discord webhook

Send every recon result to a Discord channel as a professional embed:
identifiers, profile, bans, SteamRep, CBL, location triangulation, close friends,
games, aliases and pivots — with the embed color matching the risk level
(green = LOW, yellow = MODERATE, red = HIGH).

Set it up once (choose one):

1. Create a webhook in your Discord channel: `Channel settings -> Integrations -> Webhooks`.
2. Paste the URL into `config/webhook.txt`, or
3. Set the `STEAMINTEL_WEBHOOK` environment variable, or
4. From the menu: option `14` -> `Set URL` (session only).

Then the menu sends a webhook after **every** module run (toggle off with option `14`),
and the CLI sends with `--webhook`:

```bash
# send using config/webhook.txt or STEAMINTEL_WEBHOOK
python steamintel.py 76561198000000000 --all --webhook

# send to a specific URL (overrides config)
python steamintel.py 76561198000000000 --all --webhook https://discord.com/api/webhooks/...
```

The URL is always masked when shown on screen. Failed deliveries print a clear error
and never crash the tool.

---

## Supported inputs

- SteamID64: `76561198000000000`
- SteamID2: `STEAM_0:1:12345`
- SteamID3: `[U:1:12345]`
- Profile URL: `https://steamcommunity.com/profiles/76561198000000000`
- Custom URL: `https://steamcommunity.com/id/username`
- Bare custom name: `username`

---

## Structure

```
steam-intel/
├── steamintel.py            # the whole tool (CLI + menu + all modules)
├── steamintel.bat           # transparent CMD launcher
├── steamintel.ps1           # applies transparency + runs the tool
├── requirements.txt
├── config/
│   ├── key.txt.example      # put your key in key.txt
│   └── webhook.txt.example  # put your Discord webhook URL in webhook.txt
└── SteamRep_Profiles_BannedCaution_*.csv   # optional, NOT in repo (see License)
```

---

## Sources (research)

- [xriskon/Steam-OSINT](https://github.com/xriskon/Steam-OSINT) — CLI using the Steam API (info/friends/games)
- [matiash26/steam-osint](https://github.com/matiash26/steam-osint) — mutual friends + previous nickname/URL history
- [kensdy/OSINT-Steam](https://github.com/kensdy/OSINT-Steam) — profile scraping (name/avatar/real name/location/level/status)
- [Berchez/SteamReveal](https://github.com/Berchez/SteamReveal) — geo triangulation + close-friend network + CS cheater probability;
  its public API endpoints (`/api/getCloseFriends`, `/api/getUserInfo`) are integrated as the `--reveal` source
- [Frontline-Femmes/Steam-OSINT](https://github.com/Frontline-Femmes/Steam-OSINT) — CBL checks + game ownership and playtime
- [zakhar-git/Steam-Recon](https://github.com/zakhar-git/Steam-Recon) — standalone HTML reports + ID conversion + external pivots
- [maiconwinchester/steam-osint](https://github.com/maiconwinchester/steam-osint) — nickname/avatar history + game stats

### Useful external pivots for manual checks

SteamRep · steamid.uk · SteamLadder · SteamHistory · VACList · CBL.gg · completionist.me · backpack.tf

---

## Ethical note

- The tool only uses data the account owner publicly exposes.
- Harassment, stalking, or privacy-law evasion is not permitted.
- Respect rate limits to avoid getting your own IP blocked.

---

## License

[MIT](LICENSE) © 2026 [Une Sys](https://github.com/Une-Sys).

*Note: the SteamRep ban-list dataset is third-party data and is **not** included in this
repository. Download `SteamRep_Profiles_BannedCaution_2024.csv` and place it next to
`steamintel.py` if you want offline SteamRep checks.*
