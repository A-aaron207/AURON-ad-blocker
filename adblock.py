"""
Pi-AdBlock — Lightweight Network-Wide DNS Ad Blocker for Raspberry Pi.

Uses dnsmasq on port 53 as a fast, low-RAM DNS sinkhole with curated & custom
blocklists, allowlist/blacklist rules, upstream DNS presets, pause/resume,
and live query-log telemetry.
"""

from collections import Counter
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time

import requests

logger = logging.getLogger(__name__)

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_STATE_FILE = os.path.join(_BASE_DIR, "data", "adblock_state.json")

_HOSTS_BLOCK_FILE = "/etc/pi-adblock/hosts.block"
_DNSMASQ_CONF_FILE = "/etc/dnsmasq.d/pi-adblock.conf"
_DNSMASQ_LOG_FILE = "/var/log/pi-adblock-dnsmasq.log"

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_QUERY_LINE_RE = re.compile(
    r"^(\w+\s+\d+\s+\d+:\d+:\d+)\s+dnsmasq\[\d+\]:\s+query\[([A-Z0-9]+)\]\s+(\S+)\s+from\s+(\S+)"
)
_BLOCK_LINE_RE = re.compile(
    r"dnsmasq\[\d+\]:\s+(?:/etc/pi-adblock/hosts\.block|config)\s+(\S+)\s+is\s+(?:0\.0\.0\.0|::|NXDOMAIN)"
)
_CACHE_LINE_RE = re.compile(
    r"dnsmasq\[\d+\]:\s+(?:cached|forwarded)\s+(\S+)\s+"
)

UPSTREAM_PRESETS: dict[str, dict] = {
    "cloudflare": {"label": "Cloudflare (1.1.1.1)", "servers": ["1.1.1.1", "1.0.0.1"]},
    "quad9": {"label": "Quad9 Security (9.9.9.9)", "servers": ["9.9.9.9", "149.112.112.112"]},
    "google": {"label": "Google DNS (8.8.8.8)", "servers": ["8.8.8.8", "8.8.4.4"]},
    "adguard": {"label": "AdGuard DNS (94.140.14.14)", "servers": ["94.140.14.14", "94.140.15.15"]},
}

DEFAULT_LISTS: list[dict] = [
    {
        "id": "stevenblack",
        "name": "StevenBlack Unified (Ads + Malware)",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "enabled": True,
    },
    {
        "id": "adaway",
        "name": "AdAway Mobile Ads",
        "url": "https://adaway.org/hosts.txt",
        "enabled": True,
    },
    {
        "id": "hagezi_light",
        "name": "HaGeZi Multi Light",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/light.txt",
        "enabled": False,
    },
]

_PROTECTED_DOMAINS = {
    "localhost", "localhost.localdomain", "raspberrypi", "raspberrypi.local",
    "broadcasthost", "ip6-localhost", "ip6-loopback",
}

_lock = threading.Lock()


def normalize_domain(raw: str) -> str:
    d = (raw or "").strip().lower().rstrip(".")
    if d.startswith(("http://", "https://")):
        d = d.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    return d if _DOMAIN_RE.match(d) and d not in _PROTECTED_DOMAINS else ""


def _default_state() -> dict:
    return {
        "enabled": True,
        "paused_until": 0.0,
        "upstream": "cloudflare",
        "lists": [dict(x) for x in DEFAULT_LISTS],
        "whitelist": [],
        "blacklist": [],
        "domains_count": 0,
        "last_updated": None,
    }


def load_state() -> dict:
    os.makedirs(os.path.dirname(_STATE_FILE), exist_ok=True)
    if os.path.isfile(_STATE_FILE):
        try:
            with open(_STATE_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            base = _default_state()
            base.update({k: v for k, v in data.items() if k in base})
            return base
        except Exception as exc:
            logger.warning("Failed to load adblock state: %s", exc)
    return _default_state()


def save_state(state: dict) -> None:
    os.makedirs(os.path.dirname(_STATE_FILE), exist_ok=True)
    tmp = f"{_STATE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
    os.replace(tmp, _STATE_FILE)


def get_lan_ip() -> str:
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3)
        for tok in out.stdout.split():
            if "." in tok and not tok.startswith("127."):
                return tok
    except Exception:
        pass
    return "127.0.0.1"


def is_dnsmasq_active() -> bool:
    try:
        res = subprocess.run(["systemctl", "is-active", "dnsmasq"], capture_output=True, text=True, timeout=3)
        return res.stdout.strip() == "active"
    except Exception:
        return False


def _sudo_write_file(dest_path: str, content: str, mode: str = "644") -> bool:
    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tf:
        tf.write(content)
        tmp_path = tf.name
    try:
        parent = os.path.dirname(dest_path)
        prefix = "" if os.geteuid() == 0 else "sudo "
        cmd = (
            f"{prefix}mkdir -p '{parent}' && "
            f"{prefix}cp '{tmp_path}' '{dest_path}' && "
            f"{prefix}chmod {mode} '{dest_path}'"
        )
        res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=10)
        return res.returncode == 0
    except Exception as exc:
        logger.warning("Failed to write %s: %s", dest_path, exc)
        return False
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def parse_blocklist_text(text: str) -> set[str]:
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            cand = parts[1]
        elif len(parts) == 1:
            cand = parts[0]
        else:
            continue
        dom = normalize_domain(cand)
        if dom:
            domains.add(dom)
    return domains


def _apply_dnsmasq_config(state: dict, restart: bool = True) -> dict:
    upstream_key = state.get("upstream", "cloudflare")
    servers = UPSTREAM_PRESETS.get(upstream_key, UPSTREAM_PRESETS["cloudflare"])["servers"]
    lan_ip = get_lan_ip()
    listen = f"127.0.0.1,{lan_ip}" if lan_ip != "127.0.0.1" else "127.0.0.1"

    lines = [
        "# Managed by Pi-AdBlock",
        "domain-needed",
        "bogus-priv",
        "no-resolv",
        f"listen-address={listen}",
        "bind-interfaces",
        "cache-size=2000",
        "log-queries",
        f"log-facility={_DNSMASQ_LOG_FILE}",
        f"addn-hosts={_HOSTS_BLOCK_FILE}",
    ]
    for srv in servers:
        lines.append(f"server={srv}")
    _sudo_write_file(_DNSMASQ_CONF_FILE, "\n".join(lines) + "\n")

    prefix = "" if os.geteuid() == 0 else "sudo "
    subprocess.run(
        ["bash", "-c", f"{prefix}touch '{_DNSMASQ_LOG_FILE}' && {prefix}chmod 644 '{_DNSMASQ_LOG_FILE}'"],
        capture_output=True, text=True, timeout=5,
    )
    if restart:
        cmd = ["systemctl", "restart", "dnsmasq"] if os.geteuid() == 0 else ["sudo", "systemctl", "restart", "dnsmasq"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return {"ok": res.returncode == 0, "stderr": res.stderr.strip()}
    return {"ok": True}


def _rebuild_hosts_file(state: dict, downloaded_domains: set[str] | None = None) -> int:
    now = time.time()
    active = bool(state.get("enabled", True)) and (float(state.get("paused_until", 0.0)) <= now)
    if not active:
        _sudo_write_file(_HOSTS_BLOCK_FILE, "# Pi-AdBlock paused or disabled\n")
        return 0

    domains: set[str] = set(downloaded_domains or ())
    if downloaded_domains is None and os.path.isfile(_HOSTS_BLOCK_FILE):
        try:
            with open(_HOSTS_BLOCK_FILE, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("0.0.0.0 "):
                        dom = line[8:].strip()
                        if dom:
                            domains.add(dom)
        except OSError:
            pass

    for d in state.get("blacklist", []):
        nd = normalize_domain(d)
        if nd:
            domains.add(nd)
    for d in state.get("whitelist", []):
        nd = normalize_domain(d)
        domains.discard(nd)

    payload = "# Pi-AdBlock Sinkhole\n" + "".join(f"0.0.0.0 {d}\n" for d in sorted(domains))
    _sudo_write_file(_HOSTS_BLOCK_FILE, payload)
    return len(domains)


def update_blocklists() -> dict:
    with _lock:
        state = load_state()
        collected: set[str] = set()
        list_results = []
        for lst in state.get("lists", []):
            if not lst.get("enabled"):
                continue
            try:
                resp = requests.get(lst.get("url", ""), timeout=20)
                if resp.status_code == 200:
                    parsed = parse_blocklist_text(resp.text)
                    collected.update(parsed)
                    list_results.append({"id": lst.get("id"), "ok": True, "count": len(parsed)})
                else:
                    list_results.append({"id": lst.get("id"), "ok": False, "error": f"HTTP {resp.status_code}"})
            except requests.RequestException as exc:
                list_results.append({"id": lst.get("id"), "ok": False, "error": str(exc)})

        count = _rebuild_hosts_file(state, downloaded_domains=collected if collected else None)
        state["domains_count"] = count
        state["last_updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
        save_state(state)
        svc = _apply_dnsmasq_config(state, restart=True)
        return {
            "status": "ok" if svc.get("ok") else "warning",
            "domains_count": count,
            "lists": list_results,
            "dnsmasq_active": is_dnsmasq_active(),
            "last_updated": state["last_updated"],
        }


def toggle_adblock(enabled: bool | None = None, pause_minutes: int = 0) -> dict:
    with _lock:
        state = load_state()
        if pause_minutes and pause_minutes > 0:
            state["enabled"] = True
            state["paused_until"] = time.time() + (pause_minutes * 60)
        elif enabled is not None:
            state["enabled"] = bool(enabled)
            state["paused_until"] = 0.0
        save_state(state)
        _rebuild_hosts_file(state)
        _apply_dnsmasq_config(state, restart=True)
        return get_status()


def set_upstream(upstream_key: str) -> dict:
    key = (upstream_key or "").strip().lower()
    if key not in UPSTREAM_PRESETS:
        return {"status": "error", "message": f"Unknown upstream '{upstream_key}'"}
    with _lock:
        state = load_state()
        state["upstream"] = key
        save_state(state)
        _apply_dnsmasq_config(state, restart=True)
        return get_status()


def toggle_list(list_id: str, enabled: bool) -> dict:
    with _lock:
        state = load_state()
        found = False
        for lst in state.get("lists", []):
            if lst.get("id") == list_id:
                lst["enabled"] = bool(enabled)
                found = True
        if not found:
            return {"status": "error", "message": f"Unknown list '{list_id}'"}
        save_state(state)
    return update_blocklists()


def add_custom_list(name: str, url: str) -> dict:
    clean_url = (url or "").strip()
    if not clean_url.startswith(("http://", "https://")):
        return {"status": "error", "message": "URL must start with http:// or https://"}
    clean_name = (name or clean_url.split("/")[-1] or "Custom List").strip()[:60]
    list_id = re.sub(r"[^a-z0-9_]+", "_", clean_name.lower()).strip("_") or f"list_{int(time.time())}"
    with _lock:
        state = load_state()
        lists = list(state.get("lists", []))
        if any(x.get("url") == clean_url for x in lists):
            return {"status": "error", "message": "List URL already exists"}
        lists.append({"id": list_id, "name": clean_name, "url": clean_url, "enabled": True})
        state["lists"] = lists
        save_state(state)
    return update_blocklists()


def manage_domain(action: str, domain: str) -> dict:
    nd = normalize_domain(domain)
    if not nd:
        return {"status": "error", "message": "Invalid domain name"}
    act = (action or "").strip().lower()
    with _lock:
        state = load_state()
        wl = set(state.get("whitelist", []))
        bl = set(state.get("blacklist", []))
        if act == "allow":
            wl.add(nd)
            bl.discard(nd)
        elif act == "block":
            bl.add(nd)
            wl.discard(nd)
        elif act == "remove_allow":
            wl.discard(nd)
        elif act == "remove_block":
            bl.discard(nd)
        else:
            return {"status": "error", "message": f"Unknown action '{action}'"}
        state["whitelist"] = sorted(wl)
        state["blacklist"] = sorted(bl)
        count = _rebuild_hosts_file(state)
        if count > 0:
            state["domains_count"] = count
        save_state(state)
        _apply_dnsmasq_config(state, restart=True)
        return {"status": "ok", "domain": nd, "action": act, "adblock": get_status()}


def parse_query_stats(max_lines: int = 4000) -> dict:
    total = 0
    blocked = 0
    top_blocked: Counter = Counter()
    top_clients: Counter = Counter()
    recent: list[dict] = []

    if not os.path.isfile(_DNSMASQ_LOG_FILE):
        return {
            "total_queries": 0,
            "blocked_queries": 0,
            "percent_blocked": 0.0,
            "top_blocked": [],
            "top_clients": [],
            "recent_queries": [],
        }

    try:
        with open(_DNSMASQ_LOG_FILE, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()[-max_lines:]
    except OSError:
        lines = []

    last_idx_by_domain: dict[str, int] = {}
    for line in lines:
        qm = _QUERY_LINE_RE.search(line)
        if qm:
            ts, qtype, dom, client = qm.groups()
            total += 1
            top_clients[client] += 1
            recent.append({
                "time": ts.split()[-1],
                "type": qtype,
                "domain": dom,
                "client": client,
                "status": "allowed",
            })
            last_idx_by_domain[dom] = len(recent) - 1
            continue

        bm = _BLOCK_LINE_RE.search(line)
        if bm:
            dom = bm.group(1)
            blocked += 1
            top_blocked[dom] += 1
            idx = last_idx_by_domain.get(dom)
            if idx is not None and idx < len(recent):
                recent[idx]["status"] = "blocked"
            continue

        cm = _CACHE_LINE_RE.search(line)
        if cm:
            dom = cm.group(1)
            idx = last_idx_by_domain.get(dom)
            if idx is not None and idx < len(recent) and recent[idx]["status"] == "allowed":
                recent[idx]["status"] = "cached" if "cached" in line else "forwarded"

    pct = round((blocked / total) * 100.0, 1) if total > 0 else 0.0
    return {
        "total_queries": total,
        "blocked_queries": blocked,
        "percent_blocked": pct,
        "top_blocked": [{"domain": d, "count": c} for d, c in top_blocked.most_common(10)],
        "top_clients": [{"client": c, "count": n} for c, n in top_clients.most_common(10)],
        "recent_queries": list(reversed(recent[-50:])),
    }


def get_status() -> dict:
    state = load_state()
    now = time.time()
    paused_rem = max(0, int(float(state.get("paused_until", 0.0)) - now))
    is_active = bool(state.get("enabled", True)) and paused_rem == 0
    stats = parse_query_stats()
    return {
        "enabled": bool(state.get("enabled", True)),
        "active": is_active,
        "paused_seconds": paused_rem,
        "dnsmasq_running": is_dnsmasq_active(),
        "dns_ip": get_lan_ip(),
        "upstream": state.get("upstream", "cloudflare"),
        "upstream_options": [{"id": k, "label": v["label"]} for k, v in UPSTREAM_PRESETS.items()],
        "domains_count": state.get("domains_count", 0),
        "last_updated": state.get("last_updated"),
        "lists": state.get("lists", []),
        "whitelist": state.get("whitelist", []),
        "blacklist": state.get("blacklist", []),
        **stats,
    }
