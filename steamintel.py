#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SteamIntel - a single-file OSINT tool for Steam profiles.

Collects publicly exposed Steam data: profile info, bans, aliases,
friends / close friends, geo triangulation, games, CBL, SteamRep local
list and a heuristic risk score. CLI and interactive menu included.

For educational purposes only. All findings require manual verification.

Usage:
  python steamintel.py <target> [flags]        # CLI
  python steamintel.py --menu [target]         # interactive menu
"""

import argparse
import csv
import datetime
import glob
import html
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter

__version__ = "1.0.0"


# ============================================================================
# terminal colors (white/gray on black, no icons)
# ============================================================================

ENABLE_VT = 0x0004
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
UNDERLINE = "\x1b[4m"
FG_BLACK = "\x1b[30m"
FG_DARKGRAY = "\x1b[90m"
FG_GRAY = "\x1b[37m"
FG_WHITE = "\x1b[97m"
BG_BLACK = "\x1b[40m"


def term_init():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if os.name != "nt":
        return
    if not sys.stdout.isatty():
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k32.GetConsoleMode(handle, ctypes.byref(mode)):
            k32.SetConsoleMode(handle, mode.value | ENABLE_VT)
    except Exception:
        pass


def term_color(text, *codes):
    return "".join(codes) + text + RESET


def term_white(text):
    return term_color(text, FG_WHITE)


def term_bold_white(text):
    return term_color(text, BOLD, FG_WHITE)


def term_gray(text):
    return term_color(text, FG_GRAY)


def term_darkgray(text):
    return term_color(text, FG_DARKGRAY)


def term_dim(text):
    return term_color(text, DIM, FG_GRAY)


def term_clear():
    sys.stdout.write("\x1b[2J\x1b[H")
    sys.stdout.flush()


# ============================================================================
# Steam ID resolution / conversion
# ============================================================================

STEAM64_OFFSET = 76561197960265728
STEAMID2_RE = re.compile(r"^STEAM_[01]:([01]):(\d+)$", re.IGNORECASE)
STEAMID3_RE = re.compile(r"^\[U:1:(\d+)(?::\d+)?\]$", re.IGNORECASE)
ID64_RE = re.compile(r"^\d{17}$")
STEAMID_IN_HTML_RE = re.compile(r'"steamid":"(\d{17})"')
PROFILE_URL_RE = re.compile(r"steamcommunity\.com/(?:profiles/(\d{17})|id/([^/?#]+))", re.IGNORECASE)


class ResolutionError(Exception):
    pass


def to_steamid2(steamid64):
    account_id = int(steamid64) - STEAM64_OFFSET
    return "STEAM_0:%d:%d" % (account_id % 2, account_id // 2)


def to_steamid3(steamid64):
    return "[U:1:%d]" % (int(steamid64) - STEAM64_OFFSET)


def to_accountid(steamid64):
    return int(steamid64) - STEAM64_OFFSET


def from_steamid2(text):
    m = STEAMID2_RE.match(text.strip())
    if not m:
        raise ResolutionError("invalid SteamID2: %s" % text)
    account_id = int(m.group(2)) * 2 + int(m.group(1))
    return str(account_id + STEAM64_OFFSET)


def from_steamid3(text):
    m = STEAMID3_RE.match(text.strip())
    if not m:
        raise ResolutionError("invalid SteamID3: %s" % text)
    return str(int(m.group(1)) + STEAM64_OFFSET)


def resolve_id(session, target):
    target = target.strip()
    if ID64_RE.match(target) and target.startswith("7656119"):
        return target, None
    if target.lower().startswith(("steam_0:", "steam_1:")):
        return from_steamid2(target), None
    if target.startswith("[U:1:"):
        return from_steamid3(target), None

    vanity = None
    if "steamcommunity.com" in target.lower():
        m = PROFILE_URL_RE.search(target)
        if not m:
            raise ResolutionError("unrecognized Steam URL: %s" % target)
        if m.group(1):
            return m.group(1), None
        vanity = m.group(2)
    else:
        vanity = target
        if vanity.startswith(("http://", "https://")):
            raise ResolutionError("unsupported URL: %s" % target)

    vanity = vanity.strip("/")
    if not vanity:
        raise ResolutionError("empty vanity name")
    url = "https://steamcommunity.com/id/%s" % vanity
    try:
        resp = session.get(url, allow_redirects=True, timeout=30)
    except Exception as exc:
        raise ResolutionError("network error while resolving vanity %r: %s" % (vanity, exc))
    m = PROFILE_URL_RE.search(resp.url)
    if m and m.group(1):
        return m.group(1), vanity
    m = STEAMID_IN_HTML_RE.search(resp.text)
    if m:
        return m.group(1), vanity
    if resp.status_code == 404 or "Steam Community :: Error" in resp.text[:2000]:
        raise ResolutionError("vanity %r not found (profile may not exist)" % vanity)
    raise ResolutionError("could not resolve vanity %r (Steam may be blocking this request)" % vanity)


# ============================================================================
# config (API key)
# ============================================================================

def load_api_key(root_dir=None):
    env_key = os.environ.get("STEAM_API_KEY")
    if env_key:
        return env_key.strip()
    base = root_dir or os.path.dirname(os.path.abspath(__file__))
    key_file = os.path.join(base, "config", "key.txt")
    if os.path.isfile(key_file):
        with open(key_file, "r", encoding="utf-8-sig") as fh:
            key = fh.read().strip()
        if key:
            return key
    return None


def warn_no_key():
    sys.stderr.write(
        "[!] no Steam API key found (config/key.txt or STEAM_API_KEY env var).\n"
        "    Some modules (full friends list, games via API) need a free key:\n"
        "    https://steamcommunity.com/dev/apikey\n"
    )


def load_webhook_url(root_dir=None):
    env_url = os.environ.get("STEAMINTEL_WEBHOOK")
    if env_url:
        return env_url.strip()
    base = root_dir or os.path.dirname(os.path.abspath(__file__))
    hook_file = os.path.join(base, "config", "webhook.txt")
    if os.path.isfile(hook_file):
        with open(hook_file, "r", encoding="utf-8-sig") as fh:
            url = fh.read().strip()
        if url:
            return url
    return None


def webhook_mask(url):
    if not url:
        return "-"
    if len(url) <= 12:
        return "*" * len(url)
    tail = url[-8:]
    return url[:8] + "..." + tail


# ============================================================================
# data fetching (Steam XML / Web API / CBL / aliases / SteamReveal)
# ============================================================================

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

PROFILE_XML = "https://steamcommunity.com/profiles/{}/?xml=1"
FRIENDS_XML = "https://steamcommunity.com/profiles/{}/friendslist/?xml=1"
GAMES_XML = "https://steamcommunity.com/profiles/{}/games/?tab=all&sort=name&xml=1"
ALIASES_URL = "https://steamcommunity.com/profiles/{}/ajaxaliases"

API_PLAYER_SUMMARIES = "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/"
API_FRIEND_LIST = "https://api.steampowered.com/ISteamUser/GetFriendList/v0001/"
API_OWNED_GAMES = "https://api.steampowered.com/ISteamUser/GetOwnedGames/v0001/"

STEAMREVEAL_BASE = "https://steam-reveal.vercel.app"
CBL_GRAPHQL_URL = "https://api.cbl.gg/graphql/v1/graphql"
CBL_QUERY = (
    "query SteamID($steam_id: String!) {"
    " steamID(steam_id: $steam_id) {"
    "  steam_id lapsed_at rep_points cbl_points risk active_ban_count total_ban_count"
    "  active_bans { org_name ban_type ban_reason banned_on banned_until }"
    "  expired_bans { org_name ban_type ban_reason banned_on banned_until }"
    " }"
    "}"
)


def get_session():
    import requests
    sess = requests.Session()
    sess.headers.update({"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"})
    return sess


def _get(session, url, params=None, timeout=30):
    resp = session.get(url, params=params, timeout=timeout)
    resp.raise_for_status()
    return resp


def fetch_profile(session, steamid64):
    resp = _get(session, PROFILE_XML.format(steamid64))
    root = ET.fromstring(resp.content)
    profile = root if root.tag == "profile" else root.find("profile")
    if profile is None:
        return None
    data = {}

    def text(tag):
        el = profile.find(tag)
        return el.text.strip() if el is not None and el.text and el.text.strip() else None

    data["steamID"] = text("steamID")
    data["steamID64"] = text("steamID64") or steamid64
    data["onlineState"] = text("onlineState")
    data["stateMessage"] = text("stateMessage")
    data["privacyState"] = text("privacyState")
    data["visibilityState"] = text("visibilityState")
    data["avatarIcon"] = text("avatarIcon")
    data["avatarMedium"] = text("avatarMedium")
    data["avatarFull"] = text("avatarFull")
    data["customURL"] = text("customURL")
    data["memberSince"] = text("memberSince")
    data["steamRating"] = text("steamRating")
    data["location"] = text("location")
    data["realname"] = text("realname")
    data["summary"] = text("summary")
    data["headline"] = text("headline")
    data["vacBanned"] = text("vacBanned")
    data["tradeBanState"] = text("tradeBanState")
    data["isLimitedAccount"] = text("isLimitedAccount")
    data["isGameShared"] = text("isGameShared")

    bans_el = profile.find("bans")
    if bans_el is not None:
        data["bans"] = {}
        for child in bans_el:
            data["bans"][child.tag] = child.text
    else:
        data["bans"] = {}

    groups = []
    groups_el = profile.find("groups")
    if groups_el is not None:
        for g in groups_el.findall("group"):
            gid = g.find("groupID64")
            gname = g.find("groupName")
            if gid is not None and gid.text:
                groups.append({"groupID64": gid.text.strip(),
                               "groupName": gname.text.strip() if gname is not None and gname.text else None})
    data["groups"] = groups

    mp_games = []
    mp_el = profile.find("mostPlayedGames")
    if mp_el is not None:
        for g in mp_el.findall("mostPlayedGame"):
            app = g.find("appID")
            name = g.find("gameName")
            hours = g.find("hoursPlayed")
            if app is not None and app.text:
                mp_games.append({"appID": app.text.strip(),
                                 "name": name.text.strip() if name is not None and name.text else None,
                                 "hours": hours.text.strip() if hours is not None and hours.text else None})
    data["mostPlayedGames"] = mp_games
    return data


def fetch_friends_xml(session, steamid64):
    resp = _get(session, FRIENDS_XML.format(steamid64))
    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError:
        raise RuntimeError("friends XML endpoint no longer available (Steam removed it); use a Steam API key")
    if root.tag != "friendsList":
        raise RuntimeError("friends list is not public or Steam removed the XML endpoint; use a Steam API key")
    friends = []
    for f in root.iter("friend"):
        sid = f.find("steamID64")
        if sid is not None and sid.text:
            friends.append(sid.text.strip())
    return friends


def fetch_games_xml(session, steamid64):
    resp = _get(session, GAMES_XML.format(steamid64))
    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError:
        raise RuntimeError("games XML endpoint no longer available (Steam removed it); use a Steam API key")
    if root.tag != "games":
        raise RuntimeError("games list is not public or Steam removed the XML endpoint; use a Steam API key")
    games = []
    for g in root.iter("game"):
        app = g.find("appID")
        name = g.find("name")
        hours = g.find("hoursOnRecord")
        if app is not None and app.text:
            games.append({"appID": app.text.strip(),
                          "name": name.text.strip() if name is not None and name.text else None,
                          "hoursOnRecord": hours.text.strip() if hours is not None and hours.text else None})
    return games


def fetch_aliases(session, steamid64):
    resp = _get(session, ALIASES_URL.format(steamid64))
    payload = resp.json()
    aliases = []
    if isinstance(payload, list):
        for item in payload:
            aliases.append({"name": item.get("newname"), "since": item.get("timechanged")})
    return aliases


def fetch_cbl(session, steamid64):
    try:
        resp = _get(session, CBL_GRAPHQL_URL,
                    params={"query": CBL_QUERY, "variables": '{"steam_id":"%s"}' % steamid64})
        text = resp.text
        if "steamID" in text or "rep_points" in text or "cbl_points" in text:
            payload = resp.json()
            node = (payload.get("data") or {}).get("steamID") or {}
            if node:
                return {
                    "steamid": node.get("steam_id"),
                    "cbl_rep": node.get("rep_points"),
                    "cbl_points": node.get("cbl_points"),
                    "cbl_risk": node.get("risk"),
                    "number_of_bans": node.get("total_ban_count"),
                    "active_bans": node.get("active_ban_count"),
                    "lapsed_at": node.get("lapsed_at"),
                    "banned_by": _cbl_orgs(node.get("active_bans") or []),
                    "banned_on": _cbl_bans_detail(node.get("active_bans") or []),
                }
    except Exception:
        pass
    raise RuntimeError(
        "CBL (communitybanlist.com) is unreachable from this network; "
        "check manually at https://cbl.gg/p/%s" % steamid64
    )


def _cbl_orgs(bans):
    return [b.get("org_name") for b in bans if b.get("org_name")]


def _cbl_bans_detail(bans):
    return ["%s (%s) since %s" % (b.get("ban_type"), b.get("ban_reason"), b.get("banned_on"))
            for b in bans if b.get("ban_type")]


def _reveal_request(session, path, steamid64):
    resp = session.post(STEAMREVEAL_BASE + path, json={"target": steamid64},
                        headers={"Origin": STEAMREVEAL_BASE, "Referer": STEAMREVEAL_BASE}, timeout=90)
    resp.raise_for_status()
    return resp.json()


def _ts_to_date(ts):
    if not ts:
        return None
    return time.strftime("%B %d, %Y", time.gmtime(int(ts)))


def steamreveal_close_friends(session, steamid64):
    payload = _reveal_request(session, "/api/getCloseFriends", steamid64)
    out = []
    for item in payload.get("closeFriends") or []:
        fr = item.get("friend") or {}
        ts = fr.get("createdTimestamp")
        out.append({
            "steamID64": fr.get("steamID"),
            "nickname": fr.get("nickname"),
            "realName": fr.get("realName"),
            "url": fr.get("url"),
            "visible": fr.get("visible"),
            "allowsComments": fr.get("allowsComments"),
            "personaState": fr.get("personaState"),
            "createdTimestamp": ts,
            "createdDate": _ts_to_date(ts),
            "primaryGroupID": fr.get("primaryGroupID"),
            "countryCode": fr.get("countryCode"),
            "stateCode": fr.get("stateCode"),
            "cityID": fr.get("cityID"),
            "avatar": (fr.get("avatar") or {}).get("medium"),
            "mutual_count": item.get("count", 0),
        })
    return out


def steamreveal_user_info(session, steamid64):
    payload = _reveal_request(session, "/api/getUserInfo", steamid64)
    node = payload.get("targetInfo") or {}
    ts = node.get("createdTimestamp")
    return {
        "steamID64": node.get("steamID"),
        "nickname": node.get("nickname"),
        "url": node.get("url"),
        "visible": node.get("visible"),
        "personaState": node.get("personaState"),
        "allowsComments": node.get("allowsComments"),
        "createdTimestamp": ts,
        "createdDate": _ts_to_date(ts),
        "primaryGroupID": node.get("primaryGroupID"),
        "avatar": (node.get("avatar") or {}).get("medium"),
    }


def api_friend_list(session, key, steamid64):
    resp = _get(session, API_FRIEND_LIST, params={"key": key, "steamid": steamid64})
    data = resp.json()
    friends = data.get("friendslist", {}).get("friends", [])
    return [f["steamid"] for f in friends if f.get("relationship") == "friend"]


def api_owned_games(session, key, steamid64):
    resp = _get(session, API_OWNED_GAMES,
                params={"key": key, "steamid": steamid64, "include_appinfo": 1, "include_played_free_games": 1})
    data = resp.json()
    games = []
    for g in data.get("response", {}).get("games", []):
        games.append({
            "appID": str(g.get("appid")),
            "name": g.get("name"),
            "playtime_forever_min": g.get("playtime_forever"),
            "playtime_2weeks_min": g.get("playtime_2weeks"),
            "playtime_forever_hours": round((g.get("playtime_forever") or 0) / 60, 1),
            "playtime_2weeks_hours": round((g.get("playtime_2weeks") or 0) / 60, 1),
        })
    return games


def get_friends(session, key, steamid64):
    if key:
        try:
            return api_friend_list(session, key, steamid64), "web API"
        except Exception as exc:
            sys.stderr.write("[!] API friend list failed (%s); trying public XML\n" % exc)
    return fetch_friends_xml(session, steamid64), "public XML"


def get_games(session, key, steamid64):
    if key:
        try:
            return api_owned_games(session, key, steamid64)
        except Exception as exc:
            sys.stderr.write("[!] API games failed (%s); trying public XML\n" % exc)
    return fetch_games_xml(session, steamid64)


def get_friend_list_any(session, key, steamid64):
    return get_friends(session, key, steamid64)[0]


def fetch_friend_contexts(session, steamids, cap=150, sleep=0.6):
    contexts = []
    for i, sid in enumerate(steamids[:cap]):
        try:
            prof = fetch_profile(session, sid)
            if prof:
                contexts.append(prof)
        except Exception:
            contexts.append({"steamID64": sid, "error": "fetch failed"})
        time.sleep(sleep)
        if (i + 1) % 25 == 0:
            sys.stderr.write("[+] fetched %d/%d friend profiles...\n" % (i + 1, len(steamids[:cap])))
    return contexts


# ============================================================================
# SteamRep local CSV list
# ============================================================================

STEAMREP_CACHE = {"data": None, "path": None}
STEAMREP_PATTERNS = ("SteamRep_Profiles_BannedCaution*.csv", "SteamRep*.csv")


def steamrep_find_csv(root_dir=None):
    base = root_dir or os.path.dirname(os.path.abspath(__file__))
    for pattern in STEAMREP_PATTERNS:
        hits = sorted(glob.glob(os.path.join(base, pattern)))
        if hits:
            return hits[0]
    return None


def steamrep_load(path=None):
    if STEAMREP_CACHE["data"] is not None:
        return STEAMREP_CACHE["data"]
    csv_path = path or steamrep_find_csv()
    if not csv_path:
        raise RuntimeError(
            "SteamRep CSV not found; put SteamRep_Profiles_BannedCaution_2024.csv in the tool folder")
    data = {}
    with open(csv_path, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            sid = (row.get("steamID64") or "").strip()
            if len(sid) == 17 and sid.isdigit():
                data[sid] = {"summary_rep": (row.get("summary_rep") or "").strip(),
                             "full_rep": (row.get("full_rep") or "").strip()}
    STEAMREP_CACHE["data"] = data
    STEAMREP_CACHE["path"] = csv_path
    return data


def steamrep_lookup(steamid64, path=None):
    return steamrep_load(path).get(steamid64)


def steamrep_stats(path=None):
    data = steamrep_load(path)
    banned = sum(1 for v in data.values() if v["summary_rep"] == "BANNED")
    caution = sum(1 for v in data.values() if v["summary_rep"] == "CAUTION")
    return {"path": STEAMREP_CACHE["path"], "total": len(data), "banned": banned, "caution": caution}


# ============================================================================
# analysis (triangulation, close friends, risk score)
# ============================================================================

COUNTRY_CODES = {
    "US": "United States", "GB": "United Kingdom", "CA": "Canada", "AU": "Australia",
    "DE": "Germany", "FR": "France", "NL": "Netherlands", "SE": "Sweden", "NO": "Norway",
    "FI": "Finland", "DK": "Denmark", "PL": "Poland", "CZ": "Czechia", "RU": "Russia",
    "UA": "Ukraine", "RO": "Romania", "BG": "Bulgaria", "HU": "Hungary", "AT": "Austria",
    "CH": "Switzerland", "BE": "Belgium", "IE": "Ireland", "PT": "Portugal", "ES": "Spain",
    "IT": "Italy", "GR": "Greece", "TR": "Turkey", "IL": "Israel", "EG": "Egypt",
    "SA": "Saudi Arabia", "AE": "United Arab Emirates", "QA": "Qatar", "KW": "Kuwait",
    "BH": "Bahrain", "OM": "Oman", "JO": "Jordan", "LB": "Lebanon", "SY": "Syria",
    "IQ": "Iraq", "YE": "Yemen", "MA": "Morocco", "DZ": "Algeria", "TN": "Tunisia",
    "LY": "Libya", "SD": "Sudan", "BR": "Brazil", "AR": "Argentina", "CL": "Chile",
    "CO": "Colombia", "PE": "Peru", "MX": "Mexico", "VE": "Venezuela", "UY": "Uruguay",
    "JP": "Japan", "KR": "South Korea", "CN": "China", "TW": "Taiwan", "HK": "Hong Kong",
    "IN": "India", "PK": "Pakistan", "BD": "Bangladesh", "ID": "Indonesia", "MY": "Malaysia",
    "SG": "Singapore", "TH": "Thailand", "VN": "Vietnam", "PH": "Philippines",
    "NZ": "New Zealand", "ZA": "South Africa", "NG": "Nigeria", "KE": "Kenya",
}


def country_name(code):
    return COUNTRY_CODES.get(code, code)


def triangulate_location(friend_profiles):
    counts = Counter()
    total = 0
    for p in friend_profiles:
        loc = p.get("location") if p else None
        if loc and len(loc) == 2 and loc.isalpha():
            counts[loc.upper()] += 1
            total += 1
    ranked = []
    for code, n in counts.most_common(8):
        ranked.append({"country": country_name(code), "code": code, "count": n,
                       "percent": round(n * 100.0 / total, 1) if total else 0})
    return {"sampled_friends": len(friend_profiles), "with_location": total, "top": ranked}


def triangulate_close_friends(close_friends):
    return triangulate_location([{"location": c.get("countryCode")} for c in close_friends])


def compute_close_friends(friend_ids, mutual_map):
    close = [{"steamID64": fid, "mutual_count": mutual_map.get(fid, 0)} for fid in friend_ids]
    close.sort(key=lambda x: x["mutual_count"], reverse=True)
    return close[:20]


def mutual_friends(target_id, friend_ids, session, key, cap=50, sleep=0.4):
    target_set = set(friend_ids)
    mutual_map = {}
    expanded = 0
    for sid in friend_ids[:cap]:
        try:
            theirs = set(get_friend_list_any(session, key, sid))
        except Exception:
            theirs = set()
        overlap = target_set.intersection(theirs)
        overlap.discard(sid)
        mutual_map[sid] = len(overlap)
        expanded += 1
        sys.stderr.write("[+] mutual scan %d/%d\n" % (expanded, min(cap, len(friend_ids))))
        time.sleep(sleep)
    return mutual_map


def risk_score(profile, cbl=None, steamrep_entry=None):
    score = 0
    parts = []
    bans = profile.get("bans") or {}

    if steamrep_entry:
        if steamrep_entry.get("summary_rep") == "BANNED":
            score += 40
            parts.append("SteamRep: BANNED (%s)" % steamrep_entry.get("full_rep"))
        elif steamrep_entry.get("summary_rep") == "CAUTION":
            score += 15
            parts.append("SteamRep: CAUTION (%s)" % steamrep_entry.get("full_rep"))

    def int_or(tag, default=0):
        try:
            return int(bans.get(tag) or default)
        except (TypeError, ValueError):
            return default

    vac = int_or("numberOfVACBans")
    game_bans = int_or("numberOfGameBans")
    if vac:
        score += min(60, vac * 30)
        parts.append("%d VAC ban(s)" % vac)
    if game_bans:
        score += min(40, game_bans * 20)
        parts.append("%d game ban(s)" % game_bans)

    trade = profile.get("tradeBanState")
    if trade and trade.lower() != "none":
        score += 10
        parts.append("trade ban: %s" % trade)

    if profile.get("isLimitedAccount") == "1":
        score += 10
        parts.append("limited account")

    if cbl:
        rep = cbl.get("cbl_rep")
        if isinstance(rep, (int, float)):
            if rep < 0:
                score += min(40, int(abs(rep) * 10))
                parts.append("CBL reputation %d" % rep)
        if cbl.get("active_bans"):
            score += min(30, int(cbl["active_bans"]) * 15)
            parts.append("CBL active bans: %d" % cbl["active_bans"])

    member_since = profile.get("memberSince")
    if member_since:
        from datetime import datetime, timezone
        try:
            created = datetime.strptime(member_since, "%B %d, %Y")
            age_days = (datetime.now(timezone.utc) - created.replace(tzinfo=timezone.utc)).days
            if age_days < 183:
                score += 15
                parts.append("account younger than 6 months")
            elif age_days < 365:
                score += 8
                parts.append("account younger than 1 year")
        except ValueError:
            pass

    level = profile.get("steamRating")
    try:
        if level is not None and int(level) < 3:
            score += 5
            parts.append("very low level")
    except (TypeError, ValueError):
        pass

    score = min(100, score)
    if score >= 70:
        label = "VERY HIGH"
    elif score >= 45:
        label = "HIGH"
    elif score >= 20:
        label = "MODERATE"
    else:
        label = "LOW"
    return {"score": score, "label": label, "factors": parts}


# ============================================================================
# reports (TXT / JSON / HTML)
# ============================================================================

PERSONA_STATES = {
    "0": "Offline", "1": "Online", "2": "Busy", "3": "Away",
    "4": "Snooze", "5": "Looking to Trade", "6": "Looking to Play",
}


def _persona(state):
    if state is None:
        return None
    return PERSONA_STATES.get(str(state), "state %s" % state)


def _kv_line(key, value):
    if value in (None, "", [], {}):
        return "  %-22s %s" % (key + ":", "-")
    return "  %-22s %s" % (key + ":", value)


def _close_friend_line(c, i):
    name = c.get("nickname") or c.get("steamID64")
    mutual = c.get("mutual_count")
    if mutual is None:
        return "    %2d. %s" % (i, name)
    loc = []
    if c.get("realName"):
        loc.append("real: %s" % c["realName"])
    if c.get("countryCode"):
        loc.append(c["countryCode"])
    if c.get("stateCode"):
        loc.append(c["stateCode"])
    if c.get("cityID"):
        loc.append("cityID %s" % c["cityID"])
    if c.get("createdDate"):
        loc.append("since %s" % c["createdDate"])
    extra = " | %s" % ", ".join(loc) if loc else ""
    return "    %2d. %-22s mutual: %-4d%s" % (i, name, mutual, extra)


def render_txt(data):
    L = []
    L.append("=" * 64)
    L.append(" SteamIntel OSINT Report - %s" % data.get("target"))
    L.append("=" * 64)

    ids = data.get("identifiers", {})
    L.append("[IDENTIFIERS]")
    L.append(_kv_line("SteamID64", ids.get("steamID64")))
    L.append(_kv_line("SteamID2", ids.get("steamID2")))
    L.append(_kv_line("SteamID3", ids.get("steamID3")))
    L.append(_kv_line("AccountID", ids.get("accountID")))
    L.append(_kv_line("CustomURL", ids.get("customURL")))
    L.append(_kv_line("ProfileURL", ids.get("profileURL")))
    L.append("")

    prof = data.get("profile") or {}
    L.append("[PROFILE]")
    L.append(_kv_line("Name", prof.get("steamID")))
    L.append(_kv_line("Real name", prof.get("realname")))
    L.append(_kv_line("Location", prof.get("location")))
    L.append(_kv_line("Level", prof.get("steamRating")))
    L.append(_kv_line("Member since", prof.get("memberSince")))
    L.append(_kv_line("Online state", prof.get("onlineState")))
    L.append(_kv_line("Status", prof.get("stateMessage")))
    L.append(_kv_line("Visibility", prof.get("privacyState")))
    L.append(_kv_line("Avatar", prof.get("avatarFull")))
    if prof.get("summary"):
        L.append("  Summary:")
        L.append("    " + prof["summary"])
    L.append("")

    bans = prof.get("bans") or {}
    L.append("[BANS]")
    L.append(_kv_line("VAC banned", prof.get("vacBanned")))
    L.append(_kv_line("VAC bans", bans.get("numberOfVACBans")))
    L.append(_kv_line("Game bans", bans.get("numberOfGameBans")))
    L.append(_kv_line("Days since last ban", bans.get("daysSinceLastBan")))
    L.append(_kv_line("Economy bans", bans.get("numberOfEconomyBans")))
    L.append(_kv_line("Trade ban state", prof.get("tradeBanState")))
    L.append(_kv_line("Limited account", prof.get("isLimitedAccount")))
    L.append("")

    aliases = data.get("aliases") or []
    L.append("[ALIAS HISTORY] (%d)" % len(aliases))
    for a in aliases[:50]:
        L.append("  %-30s since %s" % (a.get("name") or "-", a.get("since") or "-"))
    if len(aliases) > 50:
        L.append("  ... and %d more" % (len(aliases) - 50))
    L.append("")

    sr = data.get("steamrep")
    if sr:
        L.append("[STEAMREP LOCAL LIST]")
        if sr.get("found"):
            L.append(_kv_line("Status", sr.get("summary_rep")))
            L.append(_kv_line("Details", sr.get("full_rep")))
        else:
            L.append("  clean - not in the local banned/caution list")
        st = sr.get("stats") or {}
        L.append(_kv_line("List size", "%d total (%d banned, %d caution)" % (st.get("total", 0), st.get("banned", 0), st.get("caution", 0))))
        if st.get("path"):
            L.append(_kv_line("Source file", os.path.basename(st["path"])))
        L.append("")

    cbl = data.get("cbl")
    if cbl:
        L.append("[COMMUNITY BAN LIST]")
        L.append(_kv_line("Reputation", cbl.get("cbl_rep")))
        L.append(_kv_line("Risk rating", cbl.get("cbl_risk")))
        L.append(_kv_line("Bans (total)", cbl.get("number_of_bans")))
        L.append(_kv_line("Bans (active)", cbl.get("active_bans")))
        L.append(_kv_line("Banned by", ", ".join(cbl.get("banned_by") or [])))
        L.append(_kv_line("Banned on", ", ".join(cbl.get("banned_on") or [])))
        L.append("")

    loc = data.get("location")
    if loc:
        L.append("[LOCATION TRIANGULATION]")
        L.append("  friends sampled: %d | with public location: %d" % (loc.get("sampled_friends"), loc.get("with_location")))
        for r in loc.get("top", []):
            bar = "#" * int(r["percent"] / 2)
            L.append("  %-4s %-18s %3d (%5.1f%%) %s" % (r["code"], r["country"], r["count"], r["percent"], bar))
        L.append("")

    reveal_user = data.get("reveal_user")
    if reveal_user:
        L.append("[STEAMREVEAL USER INFO]")
        L.append(_kv_line("Nickname", reveal_user.get("nickname")))
        L.append(_kv_line("Url", reveal_user.get("url")))
        L.append(_kv_line("Created", reveal_user.get("createdDate")))
        L.append(_kv_line("Visible", reveal_user.get("visible")))
        L.append(_kv_line("Persona", _persona(reveal_user.get("personaState"))))
        L.append(_kv_line("Primary group", reveal_user.get("primaryGroupID")))
        L.append("")

    friends = data.get("friends") or {}
    if friends:
        L.append("[FRIENDS]")
        L.append(_kv_line("Count", friends.get("count")))
        if friends.get("source"):
            L.append(_kv_line("Source", friends["source"]))
        close = friends.get("close_friends") or []
        if close:
            L.append("  Close friends (top mutuals):")
            for i, c in enumerate(close[:25], 1):
                L.append(_close_friend_line(c, i))
        L.append("")

    games = data.get("games")
    if games is not None:
        L.append("[GAMES] (%d)" % len(games))
        total_h = sum(float(g.get("playtime_forever_hours") or g.get("hoursOnRecord") or 0) for g in games)
        L.append("  total playtime: %.1f hours" % total_h)
        top = sorted(games, key=lambda g: float(g.get("playtime_forever_hours") or g.get("hoursOnRecord") or 0), reverse=True)[:15]
        for g in top:
            hours = g.get("playtime_forever_hours", g.get("hoursOnRecord"))
            L.append("  %-40s %8s h  (appID %s)" % (g.get("name") or "-", hours or 0, g.get("appID")))
        L.append("")

    risk = data.get("risk")
    if risk:
        L.append("[RISK SCORE] %d/100 -> %s" % (risk["score"], risk["label"]))
        if risk["factors"]:
            for f in risk["factors"]:
                L.append("  - " + f)
        L.append("")

    L.append("[EXTERNAL PIVOTS]")
    ids64 = ids.get("steamID64") or ""
    L.append("  SteamRep:      https://steamrep.com/search?q=%s" % ids64)
    L.append("  steamid.uk:    https://steamid.uk/profile/%s" % ids64)
    L.append("  SteamLadder:   https://steamladder.com/profile/%s" % ids64)
    L.append("  SteamHistory:  https://steamhistory.net/id/%s" % ids64)
    L.append("  VACList:       https://vaclist.net/check/%s" % ids64)
    L.append("  CBL:           https://cbl.gg/p/%s" % ids64)
    L.append("  SteamSearch:   https://steamcommunity.com/search/users/#text=%s" % ids64)
    L.append("")
    L.append("Generated: %s" % data.get("generated_at"))
    L.append("NOTE: all findings require manual verification. For educational use only.")
    return "\n".join(L)


def to_json(data):
    return json.dumps(data, indent=2, ensure_ascii=False)


def write_file(directory, filename, content):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, filename)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def render_html(data):
    def esc(v):
        if v is None:
            return "-"
        return html.escape(str(v))

    ids = data.get("identifiers", {})
    prof = data.get("profile") or {}
    bans = prof.get("bans") or {}
    aliases = data.get("aliases") or []
    cbl = data.get("cbl")
    loc = data.get("location")
    friends = data.get("friends") or {}
    games = data.get("games")
    risk = data.get("risk") or {}
    id64 = ids.get("steamID64") or ""

    alias_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(a.get("name")), esc(a.get("since")))
        for a in aliases[:100])

    loc_bars = ""
    if loc:
        for r in loc.get("top", []):
            loc_bars += '<div class="bar-row"><span class="bar-label">%s (%s)</span><div class="bar-track"><div class="bar-fill" style="width:%s%%"></div></div><span class="bar-count">%d (%.1f%%)</span></div>' % (
                esc(r["country"]), esc(r["code"]), r["percent"], r["count"], r["percent"])

    friend_rows = ""
    for c in (friends.get("close_friends") or [])[:25]:
        fid = c.get("steamID64")
        identity = esc(c.get("nickname") or fid)
        meta = []
        if c.get("realName"):
            meta.append(esc(c["realName"]))
        if c.get("countryCode"):
            meta.append(esc(c["countryCode"]))
        if c.get("cityID"):
            meta.append("cityID %s" % esc(c["cityID"]))
        if c.get("createdDate"):
            meta.append(esc(c["createdDate"]))
        if c.get("personaState") is not None:
            meta.append(_persona(c.get("personaState")))
        extra = "<br><small>%s</small>" % " &middot; ".join(meta) if meta else ""
        mutual = esc(c.get("mutual_count")) if c.get("mutual_count") is not None else "-"
        link = esc(c.get("url") or ("https://steamcommunity.com/profiles/%s" % fid))
        friend_rows += "<tr><td>%s%s</td><td>%s</td><td><a href=\"%s\">profile</a></td></tr>" % (
            identity, extra, mutual, link)

    game_rows = ""
    if games is not None:
        top_g = sorted(games, key=lambda g: float(g.get("playtime_forever_hours") or g.get("hoursOnRecord") or 0), reverse=True)[:30]
        for g in top_g:
            h = g.get("playtime_forever_hours", g.get("hoursOnRecord"))
            game_rows += '<tr><td>%s</td><td>%s</td><td>%s h</td><td><a href="https://store.steampowered.com/app/%s">store</a></td></tr>' % (
                esc(g.get("name")), esc(g.get("appID")), esc(h or 0), esc(g.get("appID")))

    risk_meter = ""
    if risk:
        color = "#e74c3c" if risk["score"] >= 45 else ("#f39c12" if risk["score"] >= 20 else "#27ae60")
        factors = "".join("<li>%s</li>" % esc(f) for f in risk.get("factors", []))
        risk_meter = """
        <h2>Risk Score</h2>
        <div style="font-size:28px;color:%s;font-weight:bold">%s/100 &mdash; %s</div>
        <ul>%s</ul>""" % (color, risk.get("score", 0), esc(risk.get("label")), factors)

    cbl_html = ""
    if cbl:
        cbl_html = """
        <h2>Community Ban List (CBL)</h2>
        <table><tr><th>Rep</th><th>Risk</th><th>Bans</th><th>Active</th><th>Banned by</th></tr>
        <tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr></table>
        <p><a href="https://cbl.gg/p/%s">CBL profile</a></p>""" % (
            esc(cbl.get("cbl_rep")), esc(cbl.get("cbl_risk")), esc(cbl.get("number_of_bans")),
            esc(cbl.get("active_bans")), esc(", ".join(cbl.get("banned_by") or [])), esc(id64))

    sr_html = ""
    sr = data.get("steamrep")
    if sr:
        st = sr.get("stats") or {}
        if sr.get("found"):
            sr_html = """
            <h2>SteamRep (local list)</h2>
            <table class="kv">
            <tr><td>Status</td><td>%s</td></tr>
            <tr><td>Details</td><td>%s</td></tr>
            <tr><td>List size</td><td>%s</td></tr>
            </table>
            <p><a href="https://steamrep.com/search?q=%s">SteamRep search</a></p>""" % (
                esc(sr.get("summary_rep")), esc(sr.get("full_rep")),
                esc("%d total (%d banned, %d caution)" % (st.get("total", 0), st.get("banned", 0), st.get("caution", 0))),
                esc(id64))
        else:
            sr_html = """
            <h2>SteamRep (local list)</h2>
            <p>Clean - not in the local banned/caution list (%d total).</p>""" % st.get("total", 0)

    friends_html = ""
    if friends.get("count") is not None:
        friends_html = """
        <h2>Friends (%s, source: %s)</h2>
        <table><tr><th>SteamID64</th><th>Mutual count</th><th>Link</th></tr>%s</table>""" % (
            friends.get("count"), esc(friends.get("source")), friend_rows)

    games_html = ""
    if games is not None:
        games_html = """
        <h2>Games (%d)</h2>
        <table><tr><th>Name</th><th>AppID</th><th>Playtime</th><th>Store</th></tr>%s</table>""" % (len(games), game_rows)

    loc_html = ""
    if loc:
        loc_html = """
        <h2>Location Triangulation</h2>
        <p>%d friends sampled, %d with a public location.</p>%s""" % (
            loc.get("sampled_friends"), loc.get("with_location"), loc_bars)

    reveal_html = ""
    reveal_user = data.get("reveal_user")
    if reveal_user:
        reveal_html = """
        <h2>SteamReveal User Info</h2>
        <table class="kv">
        <tr><td>Nickname</td><td>%s</td></tr>
        <tr><td>URL</td><td><a href="%s">%s</a></td></tr>
        <tr><td>Created</td><td>%s</td></tr>
        <tr><td>Persona</td><td>%s</td></tr>
        <tr><td>Primary group</td><td>%s</td></tr>
        </table>""" % (
            esc(reveal_user.get("nickname")), esc(reveal_user.get("url")), esc(reveal_user.get("url")),
            esc(reveal_user.get("createdDate")), _persona(reveal_user.get("personaState")),
            esc(reveal_user.get("primaryGroupID")))

    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SteamIntel Report - %s</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#10141d;color:#d7dce6}
.wrap{max-width:1000px;margin:0 auto;padding:24px}
h1{color:#66c0f4}h2{color:#66c0f4;border-bottom:1px solid #2a3441;padding-bottom:6px;margin-top:32px}
table{width:100%%;border-collapse:collapse;font-size:13px}
th,td{padding:6px 10px;border-bottom:1px solid #2a3441;text-align:left;vertical-align:top}
th{background:#1a2230;color:#8f98a0}
a{color:#66c0f4;text-decoration:none}
.bar-row{display:flex;align-items:center;gap:10px;margin:6px 0}
.bar-label{width:220px}.bar-count{width:130px}
.bar-track{flex:1;background:#1a2230;height:14px;border-radius:7px}
.bar-fill{background:#66c0f4;height:14px;border-radius:7px}
.badge{display:inline-block;background:#1a2230;border:1px solid #2a3441;border-radius:6px;padding:8px 14px;margin:4px}
.foot{color:#8f98a0;font-size:12px;margin-top:40px}
.kv td:first-child{color:#8f98a0;width:200px}
</style></head><body><div class="wrap">
<h1>SteamIntel OSINT Report</h1>
<p>Target: %s &mdash; generated %s</p>
<h2>Identifiers</h2>
<table class="kv">
<tr><td>SteamID64</td><td>%s</td></tr>
<tr><td>SteamID2</td><td>%s</td></tr>
<tr><td>SteamID3</td><td>%s</td></tr>
<tr><td>AccountID</td><td>%s</td></tr>
<tr><td>Custom URL</td><td>%s</td></tr>
<tr><td>Profile</td><td><a href="%s">%s</a></td></tr>
</table>
<h2>Profile</h2>
<table class="kv">
<tr><td>Name</td><td>%s</td></tr>
<tr><td>Real name</td><td>%s</td></tr>
<tr><td>Location</td><td>%s</td></tr>
<tr><td>Level</td><td>%s</td></tr>
<tr><td>Member since</td><td>%s</td></tr>
<tr><td>Online state</td><td>%s</td></tr>
<tr><td>Status</td><td>%s</td></tr>
<tr><td>Visibility</td><td>%s</td></tr>
</table>
<h2>Bans</h2>
<table class="kv">
<tr><td>VAC banned</td><td>%s</td></tr>
<tr><td>VAC bans</td><td>%s</td></tr>
<tr><td>Game bans</td><td>%s</td></tr>
<tr><td>Days since last ban</td><td>%s</td></tr>
<tr><td>Economy bans</td><td>%s</td></tr>
<tr><td>Trade ban state</td><td>%s</td></tr>
<tr><td>Limited account</td><td>%s</td></tr>
</table>
<h2>Alias History (%d)</h2>
<table><tr><th>Alias</th><th>Since</th></tr>%s</table>
%s
%s
%s
%s
%s
%s
%s
<h2>External Pivots</h2>
<p><a class="badge" href="https://steamrep.com/search?q=%s">SteamRep</a>
<a class="badge" href="https://steamid.uk/profile/%s">steamid.uk</a>
<a class="badge" href="https://steamladder.com/profile/%s">SteamLadder</a>
<a class="badge" href="https://steamhistory.net/id/%s">SteamHistory</a>
<a class="badge" href="https://vaclist.net/check/%s">VACList</a>
<a class="badge" href="https://cbl.gg/p/%s">CBL</a></p>
<div class="foot">Generated by SteamIntel. For educational purposes only. All findings require manual verification.</div>
</div></body></html>""" % (
        esc(prof.get("steamID") or id64),
        esc(data.get("target")),
        esc(data.get("generated_at")),
        esc(ids.get("steamID64")), esc(ids.get("steamID2")), esc(ids.get("steamID3")),
        esc(ids.get("accountID")), esc(ids.get("customURL")),
        esc(ids.get("profileURL")), esc(ids.get("profileURL")),
        esc(prof.get("steamID")), esc(prof.get("realname")), esc(prof.get("location")),
        esc(prof.get("steamRating")), esc(prof.get("memberSince")),
        esc(prof.get("onlineState")), esc(prof.get("stateMessage")),
        esc(prof.get("privacyState")),
        esc(prof.get("vacBanned")), esc(bans.get("numberOfVACBans")),
        esc(bans.get("numberOfGameBans")), esc(bans.get("daysSinceLastBan")),
        esc(bans.get("numberOfEconomyBans")), esc(prof.get("tradeBanState")),
        esc(prof.get("isLimitedAccount")),
        len(aliases), alias_rows,
        cbl_html, sr_html, risk_meter, friends_html, loc_html, games_html, reveal_html,
        esc(id64), esc(id64), esc(id64), esc(id64), esc(id64), esc(id64),
    )
    return page


# ============================================================================
# Discord webhook
# ============================================================================

RISK_COLORS = {"LOW": 0x2ECC71, "MODERATE": 0xF1C40F, "HIGH": 0xE74C3C}
WEBHOOK_FIELD_LIMIT = 1000


def _wh_field(name, value):
    value = (value or "").strip()
    if not value:
        return None
    if len(value) > WEBHOOK_FIELD_LIMIT:
        value = value[: WEBHOOK_FIELD_LIMIT - 3] + "..."
    return {"name": name[:256], "value": value, "inline": False}


def _wh_profile(data):
    prof = data.get("profile") or {}
    ids = data.get("identifiers") or {}
    lines = []
    for k, v in (("Name", prof.get("steamID")),
                 ("Real name", prof.get("realname")),
                 ("Member since", prof.get("memberSince")),
                 ("Level", prof.get("steamRating")),
                 ("Location", prof.get("location")),
                 ("Visibility", prof.get("privacyState")),
                 ("Status", prof.get("onlineState"))):
        if v not in (None, ""):
            lines.append("**%s:** %s" % (k, v))
    out = "\n".join(lines)
    if ids.get("profileURL"):
        out += "\n[Profile](%s)" % ids["profileURL"]
    return out


def _wh_bans(data):
    prof = data.get("profile") or {}
    bans = prof.get("bans") or {}
    lines = []
    for k, v in (("VAC banned", bans.get("VACBanned")),
                 ("VAC bans", bans.get("numberOfVACBans")),
                 ("Game bans", bans.get("numberOfGameBans")),
                 ("Days since last ban", bans.get("daysSinceLastBan")),
                 ("Economy bans", bans.get("numberOfEconomyBans")),
                 ("Trade ban", prof.get("tradeBanState")),
                 ("Limited account", prof.get("isLimitedAccount"))):
        if v not in (None, ""):
            lines.append("**%s:** %s" % (k, v))
    return "\n".join(lines)


def _wh_identifiers(data):
    ids = data.get("identifiers") or {}
    return "\n".join("**%s:** %s" % (k, v) for k, v in (
        ("SteamID64", ids.get("steamID64")),
        ("SteamID2", ids.get("steamID2")),
        ("SteamID3", ids.get("steamID3")),
        ("AccountID", ids.get("accountID")),
        ("Custom URL", ids.get("customURL") or "-"),
    ) if v)


def _wh_steamrep(data):
    sr = data.get("steamrep")
    if not sr:
        return None
    if sr.get("found"):
        return "**Status:** %s\n**Details:** %s" % (sr.get("summary_rep"), sr.get("full_rep"))
    return "Not listed in the local banned/caution list (clean)."


def _wh_cbl(data):
    cbl = data.get("cbl")
    if not cbl:
        return None
    return "**Rep:** %s\n**Active bans:** %s" % (cbl.get("cbl_rep"), cbl.get("active_bans"))


def _wh_risk(data):
    risk = data.get("risk")
    if not risk:
        return None
    score = risk.get("score", 0)
    label = risk.get("label", "")
    parts = risk.get("parts") or []
    out = "**%s/100 - %s**" % (score, label)
    if parts:
        out += "\n- " + "\n- ".join(parts)
    return out


def _wh_location(data):
    loc = data.get("location")
    if not loc:
        return None
    lines = ["**Friends sampled:** %s  **With location:** %s" % (
        loc.get("sampled_friends"), loc.get("with_location"))]
    for c in (loc.get("top") or [])[:5]:
        lines.append("- %s (%s%%, n=%d)" % (c.get("country"), c.get("percent"), c.get("count")))
    return "\n".join(lines)


def _wh_friends(data):
    friends = data.get("friends")
    reveal = data.get("reveal_friends")
    if friends:
        out = "**Count:** %s  **Source:** %s" % (friends.get("count"), friends.get("source"))
    elif reveal is not None:
        out = "**Close friends:** %d  **Source:** SteamReveal" % len(reveal)
    else:
        return None
    top = (reveal or [])[:5]
    if top:
        rows = []
        for fr in top:
            rows.append("- %s (mutuals: %s)" % (fr.get("nickname") or fr.get("steamID64"), fr.get("mutual_count")))
        out += "\n" + "\n".join(rows)
    return out


def _wh_games(data):
    games = data.get("games")
    if not games:
        return None
    total = sum(g.get("playtime_forever", 0) or 0 for g in games)
    return "**Count:** %d  **Total playtime:** %.1f h" % (len(games), total / 60.0)


def _wh_aliases(data):
    aliases = data.get("aliases")
    if aliases is None:
        return None
    if not aliases:
        return "No alias history found."
    recent = aliases[-5:]
    return "\n".join("- %s (since %s)" % (a.get("newname"), a.get("since") or "?") for a in reversed(recent))


def _wh_pivots(id64):
    return "\n".join(
        "[SteamRep](https://steamrep.com/search?q=%s) · [steamid.uk](https://steamid.uk/profile/%s) · "
        "[SteamLadder](https://steamladder.com/profile/%s) · [CBL](https://cbl.gg/p/%s)" % (id64, id64, id64, id64))


def build_embed(data):
    ids = data.get("identifiers") or {}
    prof = data.get("profile") or {}
    risk = data.get("risk") or {}
    label = risk.get("label", "LOW")
    color = RISK_COLORS.get(label, RISK_COLORS["LOW"])
    name = prof.get("steamID") or ids.get("steamID64")
    fields = []
    labels = {"_wh_identifiers": "Identifiers", "_wh_profile": "Profile", "_wh_bans": "Bans",
              "_wh_steamrep": "SteamRep", "_wh_cbl": "CBL", "_wh_risk": "Risk Score",
              "_wh_location": "Location", "_wh_friends": "Friends", "_wh_games": "Games",
              "_wh_aliases": "Alias History"}
    for maker in (_wh_identifiers, _wh_profile, _wh_bans, _wh_steamrep, _wh_cbl,
                  _wh_risk, _wh_location, _wh_friends, _wh_games, _wh_aliases):
        f = _wh_field(labels[maker.__name__], maker(data))
        if f:
            fields.append(f)
    fields.append(_wh_field("Pivots", _wh_pivots(ids.get("steamID64") or "")))
    return {
        "color": color,
        "author": {"name": "SteamIntel OSINT"},
        "title": "Recon report: %s" % name,
        "url": ids.get("profileURL"),
        "thumbnail": {"url": prof.get("avatar")} if prof.get("avatar") else None,
        "fields": fields,
        "footer": {"text": "SteamIntel v%s  ·  %s" % (__version__, data.get("generated_at", ""))},
    }


def send_webhook(url, data):
    import requests
    payload = {"username": "SteamIntel", "embeds": [build_embed(data)]}
    resp = requests.post(url, json=payload, timeout=30)
    if resp.status_code >= 400:
        raise RuntimeError("Discord webhook returned HTTP %s: %s" % (resp.status_code, resp.text[:200]))
    return True


# ============================================================================
# CLI
# ============================================================================

BANNER = r"""
   _____ _                     _____ _______ _   _  _____ _        _
  / ____| |                   |_   _|__   __| | | ||_   _| |      | |
 | (___ | |_ __ _ _ __  ___     | |    | |  | |_| |  | | | |_ __ _| |_ _   _
  \___ \| __/ _` | '_ \/ __|    | |    | |  | __| |  | | | __/ _` | __| | | |
  ____) | || (_| | |_) |\__ \   _| |_   | |  | |_| | _| |_| || (_| | |_| |_| |
 |_____/ \__\__,_| .__/|___/  |_____|  |_|   \__|_(_)_____\__\__,_|\__|\__, |
                 | |                                                    __/ |
                 |_|  Steam OSINT tool - v{v}                     |___/
"""


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="steamintel",
        description="OSINT tool for Steam profiles (profile, friends, aliases, bans, CBL, SteamRep, geo triangulation).",
        epilog="Examples:\n"
               "  python steamintel.py 76561198000000000\n"
               "  python steamintel.py fallencs --reveal --all --html --json\n"
               "  python steamintel.py ID1 --compare ID2 --friends\n"
               "  python steamintel.py --menu [target]\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="SteamID64 / SteamID2 / SteamID3 / profile URL / custom name")
    p.add_argument("--menu", action="store_true", help="launch the interactive menu")
    p.add_argument("--compare", metavar="ID", help="second user to compute mutual friends with")
    p.add_argument("--info", action="store_true", help="profile + bans + identifiers")
    p.add_argument("--friends", action="store_true", help="friends list + close friends (mutual analysis)")
    p.add_argument("--games", action="store_true", help="owned games with playtime")
    p.add_argument("--aliases", action="store_true", help="alias / nickname history")
    p.add_argument("--cbl", action="store_true", help="Community Ban List status")
    p.add_argument("--steamrep", action="store_true", help="check against the local SteamRep banned/caution CSV")
    p.add_argument("--location", action="store_true", help="geo triangulation from friends' locations")
    p.add_argument("--reveal", action="store_true",
                   help="use the SteamReveal public API as data source (no API key needed)")
    p.add_argument("--risk", action="store_true", help="heuristic suspicion score")
    p.add_argument("--all", action="store_true", help="run every module")
    p.add_argument("--deep", type=int, metavar="N", default=0,
                   help="expand top N friends to count real mutual connections (expensive)")
    p.add_argument("--loc-limit", type=int, metavar="N", default=150,
                   help="max friends sampled for location triangulation (default 150)")
    p.add_argument("--json", action="store_true", help="also write JSON report")
    p.add_argument("--html", action="store_true", help="also write standalone HTML report")
    p.add_argument("--txt", action="store_true", help="also write TXT report to file")
    p.add_argument("--out", default="reports", help="output directory (default: reports)")
    p.add_argument("--key", help="Steam API key (overrides config/key.txt and STEAM_API_KEY)")
    p.add_argument("--webhook", nargs="?", const="__configured__", metavar="URL",
                   help="send the report to a Discord webhook (URL, or config/webhook.txt / STEAMINTEL_WEBHOOK)")
    p.add_argument("--no-banner", action="store_true", help="hide banner")
    p.add_argument("--version", action="version", version="steamintel %s" % __version__)
    return p.parse_args(argv)


def run_cli(argv):
    args = parse_args(argv)
    if args.menu:
        return {}
    if not args.no_banner:
        print(BANNER.format(v=__version__))

    session = get_session()
    if args.target is None:
        print("[!] target is required (or use --menu)")
        return {}
    try:
        steamid64, vanity = resolve_id(session, args.target)
    except ResolutionError as exc:
        print("[!] %s" % exc)
        return {}

    api_key = args.key or load_api_key()
    if api_key is None:
        warn_no_key()

    if args.all:
        args.info = args.friends = args.games = args.aliases = args.cbl = args.location = args.risk = True
        args.reveal = True
        args.steamrep = True
    do_anything = args.info or args.friends or args.games or args.aliases or args.cbl or args.location or args.risk or args.compare
    if not do_anything:
        args.info = args.friends = args.aliases = args.cbl = args.location = args.risk = True
        args.steamrep = True

    print("[+] target resolved: %s" % steamid64)

    data = {
        "tool": "steamintel",
        "version": __version__,
        "target": args.target,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "identifiers": {
            "steamID64": steamid64,
            "steamID2": to_steamid2(steamid64),
            "steamID3": to_steamid3(steamid64),
            "accountID": str(to_accountid(steamid64)),
            "customURL": vanity,
            "profileURL": "https://steamcommunity.com/profiles/%s" % steamid64,
        },
    }

    profile = None
    if args.info or args.risk:
        print("[+] fetching profile XML...")
        profile = fetch_profile(session, steamid64)
        if profile:
            data["profile"] = profile
            data["identifiers"]["customURL"] = profile.get("customURL") or vanity
        else:
            print("[!] profile XML returned no data (profile may be private or not exist)")

    if args.reveal:
        print("[+] querying SteamReveal API...")
        try:
            reveal_user = steamreveal_user_info(session, steamid64)
            reveal_friends = steamreveal_close_friends(session, steamid64)
            data["reveal_user"] = reveal_user
            data["reveal_friends"] = reveal_friends
            print("[+] reveal user: %s | close friends: %d" % (reveal_user.get("nickname"), len(reveal_friends)))
        except Exception as exc:
            print("[!] SteamReveal API unavailable (%s); falling back to direct sources" % exc)

    if args.friends or args.location or args.deep:
        reveal_friends = data.get("reveal_friends")
        if args.reveal and reveal_friends is not None:
            friend_ids = [c["steamID64"] for c in reveal_friends if c.get("steamID64")]
            friends_source = "steam-reveal close friends"
            close = reveal_friends
        else:
            try:
                friend_ids, friends_source = get_friends(session, api_key, steamid64)
            except Exception as exc:
                print("[!] friends: %s" % exc)
                if api_key is None:
                    print("[!] create config/key.txt with a free Steam API key from https://steamcommunity.com/dev/apikey")
                friend_ids, friends_source = [], "unavailable"
            close = None
        print("[+] friends fetched (%d, source: %s)" % (len(friend_ids), friends_source))

        mutual_map = {}
        if args.deep > 0:
            print("[+] expanding top %d friends for mutual-friend analysis..." % args.deep)
            mutual_map = mutual_friends(steamid64, friend_ids, session, api_key, cap=args.deep)

        data["friends"] = {
            "count": len(friend_ids),
            "source": friends_source,
            "close_friends": close if close is not None else compute_close_friends(friend_ids, mutual_map),
        }

    if args.location:
        reveal_friends = data.get("reveal_friends")
        if args.reveal and reveal_friends is not None:
            print("[+] location triangulation from SteamReveal close friends (%d)..." % len(reveal_friends))
            data["location"] = triangulate_close_friends(reveal_friends)
        else:
            print("[+] fetching friend profiles for location analysis (up to %d, rate-limited)...\n" % args.loc_limit)
            contexts = fetch_friend_contexts(session, friend_ids, cap=args.loc_limit)
            data["location"] = triangulate_location(contexts)

    if args.games:
        print("[+] fetching games...")
        try:
            data["games"] = get_games(session, api_key, steamid64)
            print("[+] games: %d" % len(data["games"]))
        except Exception as exc:
            print("[!] games: %s" % exc)
            if api_key is None:
                print("[!] create config/key.txt with a free Steam API key from https://steamcommunity.com/dev/apikey")
            data["games"] = None

    if args.aliases:
        print("[+] fetching alias history...")
        try:
            data["aliases"] = fetch_aliases(session, steamid64)
            print("[+] aliases: %d" % len(data["aliases"]))
        except Exception as exc:
            print("[!] alias history failed: %s" % exc)

    if args.cbl:
        print("[+] checking Community Ban List...")
        try:
            cbl = fetch_cbl(session, steamid64)
            data["cbl"] = cbl
            print("[+] CBL rep: %s | active bans: %s" % (cbl.get("cbl_rep"), cbl.get("active_bans")))
        except Exception as exc:
            print("[!] CBL check failed: %s" % exc)

    if args.steamrep:
        print("[+] checking local SteamRep list...")
        try:
            sr = steamrep_lookup(steamid64)
            sr_stats = steamrep_stats()
            if sr:
                data["steamrep"] = {"found": True, "summary_rep": sr["summary_rep"],
                                    "full_rep": sr["full_rep"], "stats": sr_stats}
                print("[+] SteamRep: %s | %s" % (sr["summary_rep"], sr["full_rep"]))
            else:
                data["steamrep"] = {"found": False, "stats": sr_stats}
                print("[+] SteamRep: not in the local list (clean)")
        except Exception as exc:
            print("[!] steamrep: %s" % exc)

    if args.risk:
        print("[+] computing risk score...")
        sr_entry = data.get("steamrep") if data.get("steamrep", {}).get("found") else None
        data["risk"] = risk_score(profile or {}, data.get("cbl"), steamrep_entry=sr_entry)

    if args.compare:
        print("[+] resolving comparison target...")
        other_id, _ = resolve_id(session, args.compare)
        print("[+] computing mutual friends between %s and %s..." % (steamid64, other_id))
        try:
            a_ids = set(get_friend_list_any(session, api_key, steamid64))
            b_ids = set(get_friend_list_any(session, api_key, other_id))
        except Exception as exc:
            print("[!] --compare needs a Steam API key (config/key.txt): %s" % exc)
            a_ids, b_ids = set(), set()
        mutual = sorted(a_ids & b_ids)
        data["mutual_friends_with"] = {"other": other_id, "count": len(mutual), "list": mutual}
        print("[+] mutual friends: %d" % len(mutual))

    txt = render_txt(data)
    print("\n" + txt)

    wrote = []
    if args.json:
        wrote.append(write_file(args.out, "%s.json" % steamid64, to_json(data)))
    if args.html:
        wrote.append(write_file(args.out, "%s.html" % steamid64, render_html(data)))
    if args.txt:
        wrote.append(write_file(args.out, "%s.txt" % steamid64, txt))
    for w in wrote:
        print("[+] report written: %s" % w)

    webhook_url = None
    if args.webhook:
        webhook_url = args.webhook if args.webhook != "__configured__" else load_webhook_url()
        if webhook_url is None:
            print("[!] --webhook requested but no URL configured (use --webhook URL, config/webhook.txt or STEAMINTEL_WEBHOOK)")
    if webhook_url:
        print("[+] sending report to Discord webhook...")
        try:
            send_webhook(webhook_url, data)
            print("[+] webhook delivered")
        except Exception as exc:
            print("[!] webhook failed: %s" % exc)
    return data


# ============================================================================
# interactive menu
# ============================================================================

MENU_WIDTH = 74


def menu_hr(char="\u2500"):
    return term_darkgray(char * MENU_WIDTH)


def menu_box_header():
    t = "STEAMINTEL OSINT"
    sub = "v" + __version__ + "  ·  TOOLKIT"
    inner = MENU_WIDTH - 4
    pad_t = (inner - len(t)) // 2
    pad_s = (inner - len(sub)) // 2
    print(term_white("\u2554" + "\u2550" * inner + "\u2557"))
    print(term_white("\u2551") + " " * pad_t + term_bold_white(t) + " " * (inner - len(t) - pad_t) + term_white("\u2551"))
    print(term_white("\u2551") + " " * pad_s + term_darkgray(sub) + " " * (inner - len(sub) - pad_s) + term_white("\u2551"))
    print(term_white("\u255a" + "\u2550" * inner + "\u255d"))


def menu_status(state):
    print()
    label = term_dim("Target".ljust(12))
    name = state.get("name") or state["display"]
    name_txt = term_bold_white(name) + "  " + term_gray("[%s]" % state["id64"])
    print(" " + label + name_txt)
    key_txt = term_gray("enabled") if state["api_key"] else term_darkgray("disabled")
    reveal_txt = term_white("ON") if state["reveal"] else term_darkgray("OFF")
    fmts = [term_gray(n) for n, f in (("JSON", state["json"]), ("HTML", state["html"]), ("TXT", state["txt"])) if f]
    fmts_txt = " ".join(fmts) if fmts else term_darkgray("-")
    parts = [
        term_dim("API key") + ": " + key_txt,
        term_dim("SteamReveal") + ": " + reveal_txt,
        term_dim("Webhook") + ": " + (term_white("ON") if state.get("webhook") else term_darkgray("OFF")),
        term_dim("Reports") + ": " + fmts_txt,
        term_dim("dir") + ": " + term_gray(state["out"]),
    ]
    print(" " + term_darkgray("  ·  ").join(parts))
    print()


def menu_header(state):
    term_clear()
    menu_box_header()
    menu_status(state)


def menu_print():
    for gid, gtitle in MENU_GROUPS:
        items = [i for i in MENU_ITEMS if i["group"] == gid]
        print(" " + term_dim(gtitle.ljust(MENU_WIDTH - 2, "\u2500")))
        pairs = zip(items[::2], items[1::2])
        for left, right in pairs:
            l = (" " + term_gray("[" + left["code"] + "]") + " " + term_white(left["name"].ljust(22))
                 + term_darkgray(left["desc"].ljust(18)))
            r = (term_gray("[" + right["code"] + "]") + " " + term_white(right["name"].ljust(22))
                 + term_darkgray(right["desc"].ljust(14)))
            print(l + " " * 2 + r)
        if len(items) % 2:
            last = items[-1]
            l = (" " + term_gray("[" + last["code"] + "]") + " " + term_white(last["name"].ljust(22))
                 + term_darkgray(last["desc"].ljust(18)))
            print(l)
        print()
    print(term_dim("  Type the option number and press Enter   (e.g. 2, 02, or 13)"))
    print(menu_hr())


MENU_ITEMS = [
    {"code": "01", "name": "Profile Info",       "desc": "profile, bans, identifiers",       "action": "info",           "group": "recon"},
    {"code": "02", "name": "Close Friends",      "desc": "close friends + mutuals",          "action": "friends",        "group": "recon"},
    {"code": "03", "name": "Geo Location",       "desc": "geo triangulation",                "action": "location",       "group": "recon"},
    {"code": "04", "name": "Owned Games",        "desc": "games + playtime",                 "action": "games",          "group": "recon"},
    {"code": "05", "name": "Alias History",      "desc": "previous nicknames",               "action": "aliases",        "group": "recon"},
    {"code": "06", "name": "CBL Check",          "desc": "community ban list",               "action": "cbl",            "group": "recon"},
    {"code": "07", "name": "Risk Score",         "desc": "suspicion score 0-100",            "action": "risk",           "group": "recon"},
    {"code": "08", "name": "Mutual Friends",     "desc": "vs another account",               "action": "compare",        "group": "recon"},
    {"code": "09", "name": "Full Recon",         "desc": "all modules",                      "action": "all",            "group": "recon"},
    {"code": "10", "name": "SteamReveal Source", "desc": "toggle data source",               "action": "toggle_reveal",  "group": "options"},
    {"code": "11", "name": "Report Formats",     "desc": "toggle JSON / HTML / TXT",         "action": "toggle_outputs", "group": "options"},
    {"code": "12", "name": "Change Target",      "desc": "switch target account",            "action": "change_target",  "group": "options"},
    {"code": "13", "name": "SteamRep Check",     "desc": "local banned/caution list",        "action": "steamrep",       "group": "options"},
    {"code": "14", "name": "Discord Webhook",     "desc": "send reports to Discord",          "action": "webhook",        "group": "options"},
    {"code": "00", "name": "Exit",               "desc": "quit",                             "action": "exit",           "group": "options"},
]

MENU_GROUPS = (
    ("recon", "RECON"),
    ("options", "OPTIONS"),
)


def menu_normalize(ch):
    ch = ch.strip()
    if not ch:
        return None
    if ch.isdigit():
        n = int(ch)
        if n == 0:
            return "00"
        if 1 <= n <= len(MENU_ITEMS) - 1:
            return "%02d" % n
    return ch


def menu_wait(msg="Press Enter to return to the menu..."):
    try:
        term_dim(msg)
        input()
    except EOFError:
        pass
    except KeyboardInterrupt:
        print()
        pass


def menu_run_module(state, flags):
    argv = [state["display"]] + flags + ["--no-banner"]
    print()
    try:
        data = run_cli(argv)
        return data if isinstance(data, dict) else {}
    except SystemExit:
        return {}


def menu_write_reports(state, data):
    if not data or "identifiers" not in data:
        return
    written = []
    id64 = data["identifiers"]["steamID64"]
    if state["json"]:
        written.append(write_file(state["out"], "%s.json" % id64, to_json(data)))
    if state["html"]:
        written.append(write_file(state["out"], "%s.html" % id64, render_html(data)))
    if state["txt"]:
        written.append(write_file(state["out"], "%s.txt" % id64, render_txt(data)))
    for w in written:
        print(term_gray("  saved: ") + term_dim(w))
    if state.get("webhook") and state.get("webhook_url"):
        print(" " + term_gray("webhook: ") + term_dim("sending report to Discord..."))
        try:
            send_webhook(state["webhook_url"], data)
            print(" " + term_gray("webhook: ") + term_dim("delivered"))
        except Exception as exc:
            print(" " + term_gray("webhook: ") + term_darkgray("failed: %s" % exc))


def menu_resolve(state, raw):
    sid, vanity = resolve_id(state["session"], raw)
    state["id64"] = sid
    state["vanity"] = vanity
    state["display"] = raw.strip()
    return sid, vanity


def menu_ask_target(state, initial=None):
    while True:
        term_clear()
        menu_box_header()
        print()
        print(" " + term_dim("Enter target (SteamID64 / SteamID2 / SteamID3 / URL / custom name):"))
        print(" " + term_darkgray("Example: 76561197960690195  |  fallencs  |  https://steamcommunity.com/id/fallencs"))
        print()
        raw = initial if initial else input(" " + term_bold_white("Target > ")).strip()
        if not raw:
            continue
        try:
            sid, vanity = menu_resolve(state, raw)
            state["name"] = None
            try:
                info = steamreveal_user_info(state["session"], sid)
                state["name"] = info.get("nickname") or None
            except Exception:
                pass
            print(" " + term_gray("resolved: ") + term_white(sid))
            return raw
        except ResolutionError as exc:
            print(" " + term_white("!! ") + term_gray(str(exc)))
            menu_wait("Press Enter to try again...")
            initial = None


def menu_toggle_reveal(state):
    state["reveal"] = not state["reveal"]
    print()
    print(" " + term_gray("SteamReveal source: ") + (term_white("ENABLED") if state["reveal"] else term_darkgray("DISABLED")))


def menu_toggle_outputs(state):
    term_clear()
    menu_box_header()
    print()
    print(" " + term_bold_white("Report Formats"))
    print()
    for code, name, key in (("1", "JSON", "json"), ("2", "HTML", "html"), ("3", "TXT", "txt")):
        status = term_white("ENABLED") if state[key] else term_darkgray("DISABLED")
        print(" " + term_gray("[" + code + "]") + " " + term_white(name.ljust(14)) + status)
    print(" " + term_gray("[0]") + " " + term_white("Back".ljust(14)) + term_darkgray("return to menu"))
    print()
    ch = input(" " + term_bold_white("Choice > ")).strip()
    if ch == "1":
        state["json"] = not state["json"]
    elif ch == "2":
        state["html"] = not state["html"]
    elif ch == "3":
        state["txt"] = not state["txt"]


def menu_print_webhook(state):
    term_clear()
    menu_box_header()
    print()
    print(" " + term_bold_white("Discord Webhook"))
    print()
    status = term_white("ENABLED") if state.get("webhook") else term_darkgray("DISABLED")
    print(" " + term_dim("Status".ljust(16)) + status)
    print(" " + term_dim("URL".ljust(16)) + term_gray(webhook_mask(state.get("webhook_url"))))
    print()
    print(" " + term_gray("[1]") + " " + term_white("Enable / Disable".ljust(20)) + term_darkgray("send reports to Discord"))
    print(" " + term_gray("[2]") + " " + term_white("Set URL".ljust(20)) + term_darkgray("paste a new webhook URL"))
    print(" " + term_gray("[3]") + " " + term_white("Clear URL".ljust(20)) + term_darkgray("remove the configured webhook"))
    print(" " + term_gray("[0]") + " " + term_white("Back".ljust(20)) + term_darkgray("return to the menu"))
    print()
    ch = input(" " + term_bold_white("Choice > ")).strip()
    if ch == "1":
        state["webhook"] = not state.get("webhook", False)
        print(" " + term_gray("Webhook now: ") + (term_white("ENABLED") if state["webhook"] else term_darkgray("DISABLED")))
    elif ch == "2":
        print()
        url = input(" " + term_bold_white("Webhook URL > ")).strip()
        if url:
            state["webhook_url"] = url
            state["webhook"] = True
            print(" " + term_gray("Saved for this session: ") + term_white(webhook_mask(url)))
            print(" " + term_dim("Tip: put the URL in config/webhook.txt to keep it permanently."))
    elif ch == "3":
        state["webhook_url"] = None
        state["webhook"] = False
        print(" " + term_gray("Webhook URL cleared."))


def menu_run_action(state, code):
    entry = next((i for i in MENU_ITEMS if i["code"] == code), None)
    if entry is None:
        return True
    action = entry["action"]
    if action == "exit":
        return False
    if action == "toggle_reveal":
        menu_toggle_reveal(state)
        menu_wait()
        return True
    if action == "toggle_outputs":
        menu_toggle_outputs(state)
        menu_wait()
        return True
    if action == "webhook":
        menu_print_webhook(state)
        menu_wait()
        return True
    if action == "change_target":
        menu_ask_target(state)
        return True

    flags = []
    if action == "compare":
        print()
        raw = input(" " + term_bold_white("Second account > ")).strip()
        if not raw:
            return True
        try:
            other_id, _ = resolve_id(state["session"], raw)
        except ResolutionError as exc:
            print(" " + term_white("!! ") + term_gray(str(exc)))
            menu_wait()
            return True
        flags = ["--compare", other_id, "--friends"]
    else:
        flags = ["--" + action]
    if state["reveal"] and action in ("friends", "location", "all"):
        flags.append("--reveal")

    print(term_dim("Running: %s ..." % entry["name"]))
    data = menu_run_module(state, flags)
    menu_write_reports(state, data)
    menu_wait()
    return True


def run_menu(target=None):
    print(BG_BLACK, end="")
    state = {
        "session": get_session(),
        "api_key": load_api_key(),
        "webhook_url": load_webhook_url(),
        "webhook": load_webhook_url() is not None,
        "reveal": True,
        "json": False,
        "html": False,
        "txt": False,
        "out": "reports",
        "id64": None,
        "vanity": None,
        "display": None,
        "name": None,
    }
    term_clear()
    print(BANNER.format(v=__version__))
    print(term_dim("  Steam OSINT toolkit  ·  all data is public  ·  for educational use only."))
    print()
    menu_wait("Press Enter to begin...")
    menu_ask_target(state, target)
    running = True
    while running:
        menu_header(state)
        menu_print()
        try:
            ch = input(" " + term_bold_white("Choice > ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        code = menu_normalize(ch)
        if code is None:
            continue
        valid_codes = [i["code"] for i in MENU_ITEMS]
        if code not in valid_codes:
            print()
            print(" " + term_white("!! ") + term_gray("Invalid option: '%s'. Type a number from 0 to %d and press Enter." % (ch, len(MENU_ITEMS) - 1)))
            menu_wait()
            continue
        running = menu_run_action(state, code)
    print()
    print(" " + term_dim("Session ended. SteamIntel v" + __version__))
    print()


# ============================================================================
# entry point
# ============================================================================

def main():
    term_init()
    argv = sys.argv[1:]
    if "--menu" in argv or not argv:
        rest = [a for a in argv if a != "--menu"]
        target = rest[0] if rest and not rest[0].startswith("-") else None
        run_menu(target)
        return
    data = run_cli(list(argv))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] interrupted by user")
        sys.exit(130)
    except Exception as exc:
        print("[!] unexpected error: %r" % exc)
        sys.exit(1)
