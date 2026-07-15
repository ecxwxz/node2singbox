from __future__ import annotations
import argparse
import base64
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

NODE_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "tuic",
    "hysteria2", "hysteria", "anytls", "shadowtls", "socks", "http",
}
ADBLOCK_TAG = "adblock"
ADBLOCK_TAGS = {"adblock", "geosite-category-ads-all"}
ADBLOCK_URL = (
    "https://raw.githubusercontent.com/REIJI007/"
    "AdBlock_Rule_For_Sing-box/main/adblock_reject.srs"
)


def qget(query: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        if query.get(key):
            return query[key][0]
    return default


def boolean(value: str) -> bool:
    return value.lower() in {"1", "true", "yes", "on"}


def b64decode(value: str) -> str:
    raw = value.strip() + "=" * (-len(value.strip()) % 4)
    return base64.urlsafe_b64decode(raw).decode("utf-8-sig")


def node_tag(parts, fallback: str) -> str:
    return unquote(parts.fragment).strip() or fallback


def make_tls(query: dict[str, list[str]], fallback_sni: str) -> dict:
    tls: dict = {
        "enabled": True,
        "server_name": qget(query, "sni", "serverName", "peer", default=fallback_sni),
    }
    fp = qget(query, "fp", "fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    alpn = [x for x in qget(query, "alpn").split(",") if x]
    if alpn:
        tls["alpn"] = alpn
    insecure = qget(query, "allowInsecure", "allow_insecure", "insecure")
    if insecure:
        tls["insecure"] = boolean(insecure)
    return tls


def make_transport(query: dict[str, list[str]]) -> dict | None:
    kind = qget(query, "type", default="tcp").lower()
    if kind in {"", "tcp", "none"}:
        return None
    if kind in {"ws", "httpupgrade"}:
        result: dict = {"type": kind, "path": qget(query, "path", default="/")}
        host = qget(query, "host")
        if host:
            result["headers"] = {"Host": host}
        return result
    if kind == "grpc":
        return {"type": "grpc", "service_name": qget(query, "serviceName", "service_name")}
    raise ValueError(f"unsupported transport: {kind}")


def parse_vless(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.username or not parts.hostname or not parts.port:
        raise ValueError("VLESS lacks UUID, host, or port")
    node: dict = {
        "type": "vless",
        "tag": node_tag(parts, f"vless-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "uuid": unquote(parts.username),
    }
    flow = qget(query, "flow")
    if flow:
        node["flow"] = flow
    security = qget(query, "security").lower()
    if security in {"tls", "reality"}:
        tls = make_tls(query, parts.hostname)
        if security == "reality":
            public_key = qget(query, "pbk", "publicKey", "public_key")
            if not public_key:
                raise ValueError("VLESS Reality lacks pbk")
            reality = {"enabled": True, "public_key": public_key}
            short_id = qget(query, "sid", "shortId", "short_id")
            if short_id:
                reality["short_id"] = short_id
            tls["reality"] = reality
        node["tls"] = tls
    transport = make_transport(query)
    if transport:
        node["transport"] = transport
    return node


def parse_tuic(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.username or parts.password is None or not parts.hostname or not parts.port:
        raise ValueError("TUIC must be tuic://UUID:PASSWORD@HOST:PORT")
    return {
        "type": "tuic",
        "tag": node_tag(parts, f"tuic-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "uuid": unquote(parts.username),
        "password": unquote(parts.password),
        "congestion_control": qget(query, "congestion_control", "congestion-control", default="bbr"),
        "udp_relay_mode": qget(query, "udp_relay_mode", "udp-relay-mode", default="native"),
        "tls": make_tls(query, parts.hostname),
    }


def parse_trojan(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.username or not parts.hostname or not parts.port:
        raise ValueError("Trojan lacks password, host, or port")
    node: dict = {
        "type": "trojan",
        "tag": node_tag(parts, f"trojan-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "password": unquote(parts.username),
        "tls": make_tls(query, parts.hostname),
    }
    transport = make_transport(query)
    if transport:
        node["transport"] = transport
    return node


def parse_hysteria2(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.username or not parts.hostname or not parts.port:
        raise ValueError("Hysteria2 lacks password, host, or port")
    node: dict = {
        "type": "hysteria2",
        "tag": node_tag(parts, f"hy2-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "password": unquote(parts.username),
        "tls": make_tls(query, parts.hostname),
    }
    obfs = qget(query, "obfs")
    if obfs:
        node["obfs"] = {"type": obfs, "password": qget(query, "obfs-password", "obfs_password")}
    return node


def parse_shadowsocks(link: str) -> dict:
    body, _, fragment = link[5:].partition("#")
    body = body.split("?", 1)[0]
    if "@" not in body:
        body = b64decode(body)
    credentials, address = body.rsplit("@", 1)
    if ":" not in credentials:
        credentials = b64decode(credentials)
    method, password = credentials.split(":", 1)
    parts = urlsplit("ss://" + address)
    if not parts.hostname or not parts.port:
        raise ValueError("Shadowsocks lacks host or port")
    return {
        "type": "shadowsocks",
        "tag": unquote(fragment).strip() or f"ss-{parts.hostname}",
        "server": parts.hostname,
        "server_port": parts.port,
        "method": unquote(method),
        "password": unquote(password),
    }


def parse_vmess(link: str) -> dict:
    data = json.loads(b64decode(link[8:]))
    node: dict = {
        "type": "vmess",
        "tag": data.get("ps") or f"vmess-{data['add']}",
        "server": data["add"],
        "server_port": int(data["port"]),
        "uuid": data["id"],
        "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }
    if data.get("tls"):
        node["tls"] = make_tls({"sni": [data.get("sni") or data.get("host") or data["add"]]}, data["add"])
    network = (data.get("net") or "tcp").lower()
    if network != "tcp":
        query = {"type": [network], "path": [data.get("path") or "/"], "host": [data.get("host") or ""]}
        node["transport"] = make_transport(query)
    return node


def _basic_auth(parts) -> tuple[str, str]:
    """Return (username, password) from a URL, decoding base64 userinfo if used."""
    user = parts.username or ""
    password = parts.password
    if user and password is None:
        try:
            decoded = b64decode(user)
        except Exception:
            decoded = ""
        if ":" in decoded:
            user, password = decoded.split(":", 1)
    return unquote(user), unquote(password) if password is not None else ""


def _first_int(value: str) -> int | None:
    match = re.search(r"\d+", value)
    return int(match.group()) if match else None


def parse_anytls(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.username or not parts.hostname or not parts.port:
        raise ValueError("AnyTLS must be anytls://PASSWORD@HOST:PORT")
    return {
        "type": "anytls",
        "tag": node_tag(parts, f"anytls-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "password": unquote(parts.username),
        "tls": make_tls(query, parts.hostname),
    }


def parse_hysteria(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.hostname or not parts.port:
        raise ValueError("Hysteria must be hysteria://HOST:PORT")
    node: dict = {
        "type": "hysteria",
        "tag": node_tag(parts, f"hy-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "tls": make_tls(query, parts.hostname),
    }
    auth = qget(query, "auth", "auth_str", "authStr")
    if auth:
        node["auth_str"] = auth
    obfs = qget(query, "obfs")
    if obfs:
        node["obfs"] = obfs
    up = _first_int(qget(query, "upmbps", "up_mbps", "up"))
    if up is not None:
        node["up_mbps"] = up
    down = _first_int(qget(query, "downmbps", "down_mbps", "down"))
    if down is not None:
        node["down_mbps"] = down
    return node


def parse_shadowtls(link: str) -> dict:
    parts = urlsplit(link)
    query = parse_qs(parts.query)
    if not parts.hostname or not parts.port:
        raise ValueError("ShadowTLS must be shadowtls://[PASSWORD@]HOST:PORT")
    password = unquote(parts.username) if parts.username else qget(query, "password")
    node: dict = {
        "type": "shadowtls",
        "tag": node_tag(parts, f"stls-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "version": _first_int(qget(query, "version", default="3")) or 3,
        "tls": make_tls(query, parts.hostname),
    }
    if password:
        node["password"] = password
    return node


def parse_socks(link: str) -> dict:
    parts = urlsplit(link)
    if not parts.hostname or not parts.port:
        raise ValueError("SOCKS must be socks://[USER:PASS@]HOST:PORT")
    node: dict = {
        "type": "socks",
        "tag": node_tag(parts, f"socks-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
        "version": "5",
    }
    user, password = _basic_auth(parts)
    if user:
        node["username"] = user
        node["password"] = password
    return node


def parse_http(link: str) -> dict:
    parts = urlsplit(link)
    if not parts.hostname or not parts.port:
        raise ValueError("HTTP proxy must be http://[USER:PASS@]HOST:PORT")
    node: dict = {
        "type": "http",
        "tag": node_tag(parts, f"http-{parts.hostname}"),
        "server": parts.hostname,
        "server_port": parts.port,
    }
    user, password = _basic_auth(parts)
    if user:
        node["username"] = user
        node["password"] = password
    return node


PARSERS = {
    "vless": parse_vless,
    "tuic": parse_tuic,
    "trojan": parse_trojan,
    "hysteria2": parse_hysteria2,
    "hy2": parse_hysteria2,
    "hysteria": parse_hysteria,
    "ss": parse_shadowsocks,
    "vmess": parse_vmess,
    "anytls": parse_anytls,
    "shadowtls": parse_shadowtls,
    "socks": parse_socks,
    "socks5": parse_socks,
    "http": parse_http,
}


def parse_link(link: str) -> dict:
    scheme = link.split(":", 1)[0].lower()
    if scheme not in PARSERS:
        raise ValueError(f"unsupported scheme: {scheme}")
    return PARSERS[scheme](link)


def load_template(path: Path) -> dict:
    """Load a node-free sing-box template from disk."""
    template = json.loads(path.read_text(encoding="utf-8-sig"))
    embedded_nodes = [
        outbound.get("tag", "<untagged>")
        for outbound in template.get("outbounds", [])
        if outbound.get("type") in NODE_TYPES
    ]
    if embedded_nodes:
        raise ValueError(
            "template must not contain proxy nodes: " + ", ".join(embedded_nodes)
        )
    return template


# (region, country codes, keywords, flag emoji). Codes are matched as whole
# tokens (not followed/preceded by another letter, so "HK01"/"US2" still match);
# keywords match case-insensitively with or without spaces; the flag emoji is
# matched literally. Order defines priority and the display order of groups.
REGIONS = [
    ("香港", ["HK", "HKG"], ["香港", "Hong Kong", "HongKong"], "🇭🇰"),
    ("台湾", ["TW", "TWN"], ["台湾", "臺灣", "台北", "臺北", "Taiwan"], "🇹🇼"),
    ("日本", ["JP", "JPN"], ["日本", "东京", "大阪", "Japan", "Tokyo", "Osaka"], "🇯🇵"),
    ("新加坡", ["SG", "SGP"], ["新加坡", "狮城", "Singapore"], "🇸🇬"),
    ("美国", ["US", "USA"], ["美国", "美國", "United States", "Los Angeles",
        "Seattle", "San Jose", "Silicon Valley", "New York", "Dallas",
        "Chicago", "Ashburn", "洛杉矶", "圣何塞", "西雅图", "纽约"], "🇺🇸"),
    ("韩国", ["KR", "KOR"], ["韩国", "韓國", "Korea", "Seoul", "首尔"], "🇰🇷"),
    ("英国", ["UK", "GB", "GBR"], ["英国", "英國", "United Kingdom", "Britain",
        "London", "伦敦"], "🇬🇧"),
    ("德国", ["DE", "DEU"], ["德国", "德國", "Germany", "Frankfurt", "法兰克福"], "🇩🇪"),
    ("法国", ["FR", "FRA"], ["法国", "法國", "France", "Paris", "巴黎"], "🇫🇷"),
    ("加拿大", ["CA", "CAN"], ["加拿大", "Canada", "Toronto", "多伦多"], "🇨🇦"),
    ("澳大利亚", ["AU", "AUS"], ["澳大利亚", "澳洲", "Australia", "Sydney", "悉尼"], "🇦🇺"),
    ("荷兰", ["NL", "NLD"], ["荷兰", "荷蘭", "Netherlands", "Amsterdam", "阿姆斯特丹"], "🇳🇱"),
    ("俄罗斯", ["RU", "RUS"], ["俄罗斯", "俄羅斯", "Russia", "Moscow", "莫斯科"], "🇷🇺"),
    ("印度", ["IN", "IND"], ["印度", "India", "Mumbai", "孟买"], "🇮🇳"),
    ("马来西亚", ["MY", "MYS"], ["马来西亚", "馬來西亞", "Malaysia", "Kuala Lumpur"], "🇲🇾"),
    ("泰国", ["TH", "THA"], ["泰国", "泰國", "Thailand", "Bangkok", "曼谷"], "🇹🇭"),
    ("越南", ["VN", "VNM"], ["越南", "Vietnam", "Viet Nam"], "🇻🇳"),
    ("菲律宾", ["PH", "PHL"], ["菲律宾", "菲律賓", "Philippines", "Manila"], "🇵🇭"),
    ("印度尼西亚", ["ID", "IDN"], ["印度尼西亚", "印尼", "Indonesia", "Jakarta"], "🇮🇩"),
    ("土耳其", ["TR", "TUR"], ["土耳其", "Turkey", "Turkiye", "Istanbul"], "🇹🇷"),
    ("巴西", ["BR", "BRA"], ["巴西", "Brazil", "Brasil"], "🇧🇷"),
    ("阿根廷", ["AR", "ARG"], ["阿根廷", "Argentina"], "🇦🇷"),
]

OTHER_REGION = "其他"
REGION_INDEX = {name: index for index, (name, *_rest) in enumerate(REGIONS)}

# Whole words that start with a country code but are NOT regions. Fuzzy prefix
# matching would otherwise pull e.g. "Trojan" into TR or "Auto" into AU.
CODE_STOPWORDS = {
    "AUTO", "AUDIO", "INFO", "INTL", "INSTANCE", "IDLE", "DEV", "DEFAULT",
    "DEDICATED", "TROJAN", "TRIAL", "TRAFFIC", "TRANSFER", "BRIDGE", "BRAND",
    "CACHE", "PHONE", "RUN", "RURAL", "USER", "GROUP", "MYNODE", "PHP",
    "THE", "THEME", "PRO", "PREMIUM", "VIP", "BROADCAST", "ARCHIVE",
}


def region_of(tag: str) -> str:
    upper = tag.upper()
    compact = upper.replace(" ", "")
    for region, codes, keywords, flag in REGIONS:
        if flag and flag in tag:
            return region
        for keyword in keywords:
            token = keyword.upper()
            if token in upper or token.replace(" ", "") in compact:
                return region
        for code in codes:
            # Fuzzy: match the code at the start of a word, allowing trailing
            # text so "HKPlus"/"hkplus" -> HK. The word the code starts is
            # skipped if it is a known non-region word (see CODE_STOPWORDS).
            for match in re.finditer(rf"(?<![A-Z]){code}[A-Z]*", upper):
                if match.group() not in CODE_STOPWORDS:
                    return region
    return OTHER_REGION


def region_sort_key(region: str) -> int:
    """Known regions keep REGIONS order; '其他' sorts last."""
    return REGION_INDEX.get(region, len(REGIONS))


def parse_lines(lines: list[str]) -> list[dict]:
    nodes = []
    errors = []
    for number, raw in enumerate(lines, 1):
        link = raw.strip()
        if not link or link.startswith("#"):
            continue
        try:
            nodes.append(parse_link(link))
        except Exception as exc:
            errors.append(f"line {number}: {exc}")
    if errors:
        raise ValueError("\n".join(errors))
    if not nodes:
        raise ValueError("input contains no nodes")
    return nodes


def configure_adblock(template: dict, enabled: bool) -> None:
    dns_rules = template.setdefault("dns", {}).setdefault("rules", [])
    route = template.setdefault("route", {})
    route_rules = route.setdefault("rules", [])
    rule_sets = route.setdefault("rule_set", [])

    def is_adblock_rule(rule: dict) -> bool:
        value = rule.get("rule_set")
        tags = {value} if isinstance(value, str) else set(value or [])
        return bool(tags & ADBLOCK_TAGS)

    dns_rules[:] = [rule for rule in dns_rules if not is_adblock_rule(rule)]
    route_rules[:] = [rule for rule in route_rules if not is_adblock_rule(rule)]
    rule_sets[:] = [item for item in rule_sets if item.get("tag") not in ADBLOCK_TAGS]
    if not enabled:
        return

    dns_rules.insert(0, {"rule_set": ADBLOCK_TAG, "action": "reject"})
    insert_at = next(
        (index for index, rule in enumerate(route_rules) if rule.get("action") not in {"sniff", "hijack-dns"}),
        len(route_rules),
    )
    route_rules.insert(insert_at, {"rule_set": ADBLOCK_TAG, "action": "reject"})
    rule_sets.insert(
        0,
        {
            "type": "remote",
            "tag": ADBLOCK_TAG,
            "format": "binary",
            "url": ADBLOCK_URL,
            "http_client": route.get("default_http_client", "rule-set-download"),
            "update_interval": "1h",
        },
    )


def convert(
    template: dict,
    nodes: list[dict],
    group_regions: bool = False,
    enable_adblock: bool = True,
) -> dict:
    tags = [node["tag"] for node in nodes]
    duplicates = sorted({tag for tag in tags if tags.count(tag) > 1})
    if duplicates:
        raise ValueError("duplicate tags: " + ", ".join(duplicates))

    fixed = [outbound for outbound in template["outbounds"] if outbound.get("type") not in NODE_TYPES]
    proxy = next((outbound for outbound in fixed if outbound.get("tag") == "proxy"), None)
    auto = next((outbound for outbound in fixed if outbound.get("tag") == "auto"), None)
    if not proxy or not auto:
        raise ValueError("template must contain proxy and auto outbounds")
    configure_adblock(template, enable_adblock)
    region_autos: list[dict] = []
    region_selectors: list[dict] = []
    if group_regions:
        grouped: dict[str, list[str]] = {}
        for node in nodes:
            grouped.setdefault(region_of(node["tag"]), []).append(node["tag"])
        # Reuse the global "auto" urltest's settings (url/interval/tolerance…)
        # for every per-region urltest so they behave consistently.
        auto_extra = {
            key: value
            for key, value in auto.items()
            if key not in {"type", "tag", "outbounds"}
        }
        for region in sorted(grouped, key=region_sort_key):
            region_tags = grouped[region]
            auto_tag = f"{region}-Auto"
            region_autos.append(
                {"type": "urltest", "tag": auto_tag, "outbounds": list(region_tags), **auto_extra}
            )
            region_selectors.append(
                {
                    "type": "selector",
                    "tag": f"[区域] {region}",
                    "outbounds": [auto_tag, *region_tags],
                }
            )
        proxy["outbounds"] = ["auto", *(group["tag"] for group in region_selectors)]
    else:
        proxy["outbounds"] = tags
    auto["outbounds"] = tags
    template["outbounds"] = fixed + region_autos + region_selectors + nodes
    return template


def render(
    template_path: Path,
    lines: list[str],
    group_regions: bool,
    enable_adblock: bool,
) -> tuple[str, int]:
    nodes = parse_lines(lines)
    result = convert(
        load_template(template_path),
        nodes,
        group_regions=group_regions,
        enable_adblock=enable_adblock,
    )
    return json.dumps(result, ensure_ascii=False, indent=2) + "\n", len(nodes)


def launch_ui(default_template: Path) -> int:
    try:
        from PySide6.QtCore import (
            QEasingCurve,
            QPropertyAnimation,
            QRegularExpression,
            QSettings,
            Qt,
            QTimer,
            Signal,
        )
        from PySide6.QtGui import (
            QColor,
            QDragEnterEvent,
            QDropEvent,
            QFont,
            QGuiApplication,
            QKeySequence,
            QShortcut,
            QSyntaxHighlighter,
            QTextCharFormat,
        )
        from PySide6.QtWidgets import (
            QApplication,
            QCheckBox,
            QFileDialog,
            QFrame,
            QGraphicsDropShadowEffect,
            QGraphicsOpacityEffect,
            QHBoxLayout,
            QLabel,
            QLineEdit,
            QMainWindow,
            QMessageBox,
            QPlainTextEdit,
            QPushButton,
            QSizePolicy,
            QSplitter,
            QVBoxLayout,
            QWidget,
        )
    except ImportError as exc:
        print(
            "PySide6 is required for the UI. Install it with: "
            "python -m pip install PySide6",
            file=sys.stderr,
        )
        print(f"Import error: {exc}", file=sys.stderr)
        return 2

    PALETTE = {
        "window": "#fff8e7",
        "sidebar": "#f7e8b8",
        "card": "#fffdf5",
        "card_alt": "#fff9df",
        "editor": "#fffef8",
        "border": "#ead9a6",
        "border_strong": "#dcc27a",
        "text": "#3f321f",
        "muted": "#8a7654",
        "accent": "#d97706",
        "accent_hover": "#b85f05",
        "accent_soft": "#ffedb8",
        "success": "#4d7c0f",
        "danger": "#b42318",
        "selection": "#fde68a",
    }

    class JsonHighlighter(QSyntaxHighlighter):
        def __init__(self, document):
            super().__init__(document)
            self.rules = []

            def add(pattern: str, color: str, bold: bool = False) -> None:
                fmt = QTextCharFormat()
                fmt.setForeground(QColor(color))
                if bold:
                    fmt.setFontWeight(QFont.Weight.DemiBold)
                self.rules.append((QRegularExpression(pattern), fmt))

            add(r'"(?:\\.|[^"\\])*"(?=\s*:)', "#9a6700", True)
            add(r':\s*\K"(?:\\.|[^"\\])*"', "#287271")
            add(r'\b-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?\b', "#7c3aed")
            add(r'\b(?:true|false|null)\b', "#c2410c", True)
            add(r'[{}\[\],:]', "#8a7654")

        def highlightBlock(self, text: str) -> None:
            for expression, fmt in self.rules:
                iterator = expression.globalMatch(text)
                while iterator.hasNext():
                    match = iterator.next()
                    self.setFormat(match.capturedStart(), match.capturedLength(), fmt)

    class DropEditor(QPlainTextEdit):
        fileDropped = Signal(str)

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setAcceptDrops(True)

        def dragEnterEvent(self, event: QDragEnterEvent) -> None:
            mime = event.mimeData()
            if mime.hasUrls() or mime.hasText():
                event.acceptProposedAction()
            else:
                super().dragEnterEvent(event)

        def dropEvent(self, event: QDropEvent) -> None:
            mime = event.mimeData()
            if mime.hasUrls() and mime.urls():
                path = mime.urls()[0].toLocalFile()
                if path:
                    self.fileDropped.emit(path)
                    event.acceptProposedAction()
                    return
            if mime.hasText():
                self.insertPlainText(mime.text())
                event.acceptProposedAction()
                return
            super().dropEvent(event)

    class StudioWindow(QMainWindow):
        def __init__(self):
            super().__init__()
            self.settings = QSettings("SFW", "ConfigStudio")
            self.last_json = ""
            self.output_animation = None
            self.setWindowTitle("SFW Config Studio")
            self.resize(1280, 820)
            self.setMinimumSize(980, 680)
            self.setAcceptDrops(True)
            self._build()
            self._restore()
            self._bind_shortcuts()
            QTimer.singleShot(0, self._animate_startup)

        def _shadow(self, widget: QWidget, blur: int = 28, y: int = 7) -> None:
            shadow = QGraphicsDropShadowEffect(widget)
            shadow.setBlurRadius(blur)
            shadow.setOffset(0, y)
            shadow.setColor(QColor(112, 82, 28, 38))
            widget.setGraphicsEffect(shadow)

        def _section_label(self, text: str) -> QLabel:
            label = QLabel(text.upper())
            label.setObjectName("sectionLabel")
            return label

        def _path_row(self, value: str, action) -> tuple[QWidget, QLineEdit]:
            box = QFrame()
            box.setObjectName("pathBox")
            layout = QHBoxLayout(box)
            layout.setContentsMargins(12, 4, 4, 4)
            layout.setSpacing(8)
            edit = QLineEdit(value)
            edit.setObjectName("pathEdit")
            button = QPushButton("浏览")
            button.setObjectName("ghostButton")
            button.clicked.connect(action)
            layout.addWidget(edit, 1)
            layout.addWidget(button)
            return box, edit

        def _editor_card(self, title: str, description: str, output: bool = False):
            card = QFrame()
            card.setObjectName("editorCard")
            layout = QVBoxLayout(card)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.setSpacing(0)

            head = QFrame()
            head.setObjectName("editorHeader")
            head_layout = QHBoxLayout(head)
            head_layout.setContentsMargins(18, 12, 18, 12)
            title_box = QVBoxLayout()
            title_label = QLabel(title)
            title_label.setObjectName("editorTitle")
            description_label = QLabel(description)
            description_label.setObjectName("editorDescription")
            title_box.addWidget(title_label)
            title_box.addWidget(description_label)
            head_layout.addLayout(title_box)
            head_layout.addStretch()

            counter = QLabel("0")
            counter.setObjectName("counterChip")
            head_layout.addWidget(counter)

            editor = QPlainTextEdit() if output else DropEditor()
            editor.setObjectName("codeEditor")
            editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
            editor.setTabStopDistance(28)
            editor.setFont(QFont("Cascadia Mono", 10))
            editor.setPlaceholderText(
                "生成的 config.json 将显示在这里"
                if output
                else "在此粘贴分享链接，每行一个\n\n或拖入一个 .txt 文件"
            )
            if output:
                editor.setReadOnly(True)
                JsonHighlighter(editor.document())

            layout.addWidget(head)
            layout.addWidget(editor, 1)
            self._shadow(card, 22, 5)
            return card, editor, counter

        def _build(self) -> None:
            self.setStyleSheet(
                f"""
                QMainWindow, QWidget#root {{
                    background: {PALETTE['window']};
                    color: {PALETTE['text']};
                    font-family: "Segoe UI";
                    font-size: 10pt;
                }}
                QFrame#sidebar {{
                    background: {PALETTE['sidebar']};
                    border-right: 1px solid {PALETTE['border_strong']};
                }}
                QLabel#brand {{
                    color: {PALETTE['text']};
                    font-size: 22pt;
                    font-weight: 700;
                }}
                QLabel#brandSub, QLabel#subtitle, QLabel#editorDescription {{
                    color: {PALETTE['muted']};
                }}
                QLabel#sectionLabel {{
                    color: {PALETTE['muted']};
                    font-size: 8pt;
                    font-weight: 700;
                    letter-spacing: 1px;
                    margin-top: 8px;
                }}
                QLabel#pageTitle {{
                    color: {PALETTE['text']};
                    font-size: 20pt;
                    font-weight: 700;
                }}
                QLabel#versionBadge, QLabel#statChip, QLabel#counterChip {{
                    background: {PALETTE['accent_soft']};
                    color: #8a4b08;
                    border: 1px solid {PALETTE['border_strong']};
                    border-radius: 11px;
                    padding: 4px 10px;
                    font-size: 9pt;
                    font-weight: 600;
                }}
                QFrame#pathBox {{
                    background: {PALETTE['card']};
                    border: 1px solid {PALETTE['border']};
                    border-radius: 10px;
                }}
                QLineEdit#pathEdit {{
                    background: transparent;
                    border: none;
                    color: {PALETTE['text']};
                    selection-background-color: {PALETTE['selection']};
                }}
                QPushButton {{
                    min-height: 34px;
                    border-radius: 9px;
                    padding: 0 15px;
                    font-weight: 600;
                }}
                QPushButton#primaryButton {{
                    background: {PALETTE['accent']};
                    color: white;
                    border: none;
                }}
                QPushButton#primaryButton:hover {{
                    background: {PALETTE['accent_hover']};
                }}
                QPushButton#primaryButton:pressed {{
                    padding-top: 2px;
                }}
                QPushButton#secondaryButton, QPushButton#ghostButton {{
                    background: {PALETTE['card']};
                    color: {PALETTE['text']};
                    border: 1px solid {PALETTE['border']};
                }}
                QPushButton#secondaryButton:hover, QPushButton#ghostButton:hover {{
                    background: {PALETTE['accent_soft']};
                    border-color: {PALETTE['border_strong']};
                }}
                QPushButton#dangerButton {{
                    background: transparent;
                    color: {PALETTE['danger']};
                    border: 1px solid #efc7b9;
                }}
                QPushButton#dangerButton:hover {{
                    background: #fff0eb;
                }}
                QCheckBox {{
                    color: {PALETTE['text']};
                    spacing: 10px;
                    padding: 5px 0;
                }}
                QCheckBox::indicator {{
                    width: 34px;
                    height: 18px;
                    border-radius: 9px;
                    background: #d8cba5;
                    border: 1px solid #c8b77f;
                }}
                QCheckBox::indicator:checked {{
                    background: {PALETTE['accent']};
                    border-color: {PALETTE['accent']};
                    image: none;
                }}
                QFrame#editorCard {{
                    background: {PALETTE['card']};
                    border: 1px solid {PALETTE['border']};
                    border-radius: 14px;
                }}
                QFrame#editorHeader {{
                    background: {PALETTE['card_alt']};
                    border: none;
                    border-bottom: 1px solid {PALETTE['border']};
                    border-top-left-radius: 14px;
                    border-top-right-radius: 14px;
                }}
                QLabel#editorTitle {{
                    color: {PALETTE['text']};
                    font-size: 11pt;
                    font-weight: 700;
                }}
                QPlainTextEdit#codeEditor {{
                    background: {PALETTE['editor']};
                    color: {PALETTE['text']};
                    border: none;
                    border-bottom-left-radius: 14px;
                    border-bottom-right-radius: 14px;
                    padding: 12px;
                    selection-background-color: {PALETTE['selection']};
                }}
                QSplitter::handle {{
                    background: transparent;
                    width: 10px;
                }}
                QScrollBar:vertical {{
                    background: transparent;
                    width: 10px;
                    margin: 4px 2px;
                }}
                QScrollBar::handle:vertical {{
                    background: #d8c18a;
                    min-height: 34px;
                    border-radius: 4px;
                }}
                QScrollBar::handle:vertical:hover {{
                    background: #c7a95f;
                }}
                QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                    height: 0;
                }}
                QLabel#status {{
                    color: {PALETTE['muted']};
                    padding: 5px 0;
                }}
                QLabel#privacy {{
                    color: {PALETTE['muted']};
                    background: rgba(255, 253, 245, 0.55);
                    border: 1px solid {PALETTE['border']};
                    border-radius: 10px;
                    padding: 10px;
                }}
                """
            )

            root = QWidget()
            root.setObjectName("root")
            self.setCentralWidget(root)
            shell = QHBoxLayout(root)
            shell.setContentsMargins(0, 0, 0, 0)
            shell.setSpacing(0)

            sidebar = QFrame()
            sidebar.setObjectName("sidebar")
            sidebar.setFixedWidth(300)
            side = QVBoxLayout(sidebar)
            side.setContentsMargins(24, 26, 24, 22)
            side.setSpacing(10)

            brand_row = QHBoxLayout()
            brand = QLabel("SFW Studio")
            brand.setObjectName("brand")
            version = QLabel("1.14")
            version.setObjectName("versionBadge")
            brand_row.addWidget(brand)
            brand_row.addStretch()
            brand_row.addWidget(version)
            side.addLayout(brand_row)

            brand_sub = QLabel("sing-box 配置生成器")
            brand_sub.setObjectName("brandSub")
            side.addWidget(brand_sub)
            side.addSpacing(14)

            side.addWidget(self._section_label("路径"))
            template_box, self.template_edit = self._path_row(str(default_template), self.choose_template)
            side.addWidget(template_box)
            output_box, self.output_edit = self._path_row(str(Path.cwd() / "config.json"), self.choose_output)
            side.addWidget(output_box)

            side.addSpacing(10)
            side.addWidget(self._section_label("选项"))
            self.group_check = QCheckBox("按区域分组节点")
            self.group_check.setChecked(True)
            self.adblock_check = QCheckBox("启用 REIJI007 广告拦截")
            self.adblock_check.setChecked(True)
            side.addWidget(self.group_check)
            side.addWidget(self.adblock_check)

            side.addSpacing(10)
            side.addWidget(self._section_label("操作"))
            clear_button = QPushButton("清空输入")
            clear_button.setObjectName("dangerButton")
            clear_button.clicked.connect(self.clear_all)
            side.addWidget(clear_button)
            side.addStretch()

            privacy = QLabel("所有转换均在本地完成，没有泄露风险\n开发者https://github.com/ecxwxz")
            privacy.setObjectName("privacy")
            privacy.setWordWrap(True)
            side.addWidget(privacy)
            shell.addWidget(sidebar)

            content = QWidget()
            content_layout = QVBoxLayout(content)
            content_layout.setContentsMargins(26, 24, 26, 18)
            content_layout.setSpacing(16)

            header = QHBoxLayout()
            heading = QVBoxLayout()
            page_title = QLabel("转换")
            page_title.setObjectName("pageTitle")
            subtitle = QLabel("将分享链接批量转换为当前 SFW sing-box 配置")
            subtitle.setObjectName("subtitle")
            heading.addWidget(page_title)
            heading.addWidget(subtitle)
            header.addLayout(heading)
            header.addStretch()
            self.node_stat = QLabel("0 个节点")
            self.node_stat.setObjectName("statChip")
            self.group_stat = QLabel("0 个分组")
            self.group_stat.setObjectName("statChip")
            header.addWidget(self.node_stat)
            header.addWidget(self.group_stat)
            content_layout.addLayout(header)

            splitter = QSplitter(Qt.Orientation.Horizontal)
            splitter.setChildrenCollapsible(False)
            self.input_card, self.input_editor, self.input_counter = self._editor_card(
                "输入", "分享链接 · 或拖入 TXT 文件"
            )
            self.output_card, self.output_editor, self.output_counter = self._editor_card(
                "输出", "JSON 配置 · 只读，可复制或保存", output=True
            )
            splitter.addWidget(self.input_card)
            splitter.addWidget(self.output_card)
            splitter.setSizes([560, 560])
            content_layout.addWidget(splitter, 1)

            action_row = QHBoxLayout()
            self.status_label = QLabel("就绪")
            self.status_label.setObjectName("status")
            action_row.addWidget(self.status_label)
            action_row.addStretch()

            copy_button = QPushButton("复制 JSON")
            copy_button.setObjectName("secondaryButton")
            copy_button.clicked.connect(self.copy_output)
            save_button = QPushButton("保存文件")
            save_button.setObjectName("secondaryButton")
            save_button.clicked.connect(self.save_output)
            generate_button = QPushButton("生成配置")
            generate_button.setObjectName("primaryButton")
            generate_button.clicked.connect(self.generate)
            action_row.addWidget(copy_button)
            action_row.addWidget(save_button)
            action_row.addWidget(generate_button)
            content_layout.addLayout(action_row)
            shell.addWidget(content, 1)

            self.input_editor.textChanged.connect(self.update_input_stats)
            self.input_editor.fileDropped.connect(self.load_link_file)

        def _bind_shortcuts(self) -> None:
            QShortcut(QKeySequence("Ctrl+Return"), self, activated=self.generate)
            QShortcut(QKeySequence("Ctrl+S"), self, activated=self.save_output)
            QShortcut(QKeySequence("Ctrl+Shift+C"), self, activated=self.copy_output)
            QShortcut(QKeySequence("Ctrl+L"), self, activated=self.input_editor.setFocus)

        def _restore(self) -> None:
            geometry = self.settings.value("geometry")
            if geometry:
                self.restoreGeometry(geometry)
            saved_template = self.settings.value("template", "", type=str)
            # Ignore a stale saved path that no longer exists (e.g. an old
            # relative path); fall back to the absolute default beside the script.
            if saved_template and Path(saved_template).exists():
                self.template_edit.setText(saved_template)
            self.output_edit.setText(
                self.settings.value("output", self.output_edit.text(), type=str)
            )
            self.group_check.setChecked(
                self.settings.value("group_regions", True, type=bool)
            )
            self.adblock_check.setChecked(
                self.settings.value("adblock", True, type=bool)
            )

        def _animate_startup(self) -> None:
            self.setWindowOpacity(0.0)
            self.show()
            animation = QPropertyAnimation(self, b"windowOpacity", self)
            animation.setDuration(260)
            animation.setStartValue(0.0)
            animation.setEndValue(1.0)
            animation.setEasingCurve(QEasingCurve.Type.OutCubic)
            animation.start()
            self.startup_animation = animation

        def _animate_output(self) -> None:
            effect = QGraphicsOpacityEffect(self.output_card)
            self.output_card.setGraphicsEffect(effect)
            animation = QPropertyAnimation(effect, b"opacity", self)
            animation.setDuration(220)
            animation.setStartValue(0.15)
            animation.setEndValue(1.0)
            animation.setEasingCurve(QEasingCurve.Type.OutCubic)
            animation.finished.connect(self._restore_output_shadow)
            animation.start()
            self.output_animation = animation

        def _restore_output_shadow(self) -> None:
            self.output_card.setGraphicsEffect(None)
            self._shadow(self.output_card, 22, 5)

        def set_status(self, text: str, success: bool | None = None) -> None:
            self.status_label.setText(text)
            if success is True:
                self.status_label.setStyleSheet(f"color: {PALETTE['success']};")
            elif success is False:
                self.status_label.setStyleSheet(f"color: {PALETTE['danger']};")
            else:
                self.status_label.setStyleSheet(f"color: {PALETTE['muted']};")

        def update_input_stats(self) -> None:
            lines = [
                line.strip()
                for line in self.input_editor.toPlainText().splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            count = len(lines)
            self.input_counter.setText(str(count))
            self.node_stat.setText(f"{count} 个节点")

        def choose_template(self) -> None:
            path, _ = QFileDialog.getOpenFileName(
                self, "选择模板文件", self.template_edit.text(), "JSON (*.json);;所有文件 (*)"
            )
            if path:
                self.template_edit.setText(path)

        def choose_output(self) -> None:
            path, _ = QFileDialog.getSaveFileName(
                self, "保存 sing-box 配置", self.output_edit.text(), "JSON (*.json)"
            )
            if path:
                if not path.lower().endswith(".json"):
                    path += ".json"
                self.output_edit.setText(path)

        def load_link_file(self, filename: str) -> None:
            try:
                text = Path(filename).read_text(encoding="utf-8-sig")
                self.input_editor.setPlainText(text)
                self.set_status(f"已载入 {Path(filename).name}")
            except OSError as exc:
                QMessageBox.critical(self, "读取失败", str(exc))

        def generate(self) -> bool:
            try:
                result, count = render(
                    Path(self.template_edit.text()),
                    self.input_editor.toPlainText().splitlines(),
                    self.group_check.isChecked(),
                    self.adblock_check.isChecked(),
                )
                self.last_json = result
                self.output_editor.setPlainText(result)
                config = json.loads(result)
                region_count = sum(
                    1
                    for outbound in config.get("outbounds", [])
                    if outbound.get("tag", "").startswith("[区域]")
                )
                self.output_counter.setText(f"{len(result.encode('utf-8')) // 1024} KB")
                self.node_stat.setText(f"{count} 个节点")
                self.group_stat.setText(f"{region_count} 个分组")
                self.set_status(
                    f"生成成功 · {count} 个节点 · {region_count} 个区域",
                    True,
                )
                self._animate_output()
                return True
            except Exception as exc:
                self.set_status("生成失败", False)
                QMessageBox.critical(self, "生成失败", str(exc))
                return False

        def copy_output(self) -> None:
            if not self.last_json and not self.generate():
                return
            QGuiApplication.clipboard().setText(self.last_json)
            self.set_status("JSON 已复制到剪贴板", True)

        def save_output(self) -> None:
            if not self.generate():
                return
            try:
                path = Path(self.output_edit.text())
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(self.last_json, encoding="utf-8")
                self.set_status(f"已保存到 {path}", True)
            except OSError as exc:
                self.set_status("保存失败", False)
                QMessageBox.critical(self, "保存失败", str(exc))

        def clear_all(self) -> None:
            if self.input_editor.toPlainText().strip():
                answer = QMessageBox.question(
                    self,
                    "确认清空",
                    "确定要清空所有内容吗？",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
            self.input_editor.clear()
            self.output_editor.clear()
            self.last_json = ""
            self.output_counter.setText("0")
            self.group_stat.setText("0 个分组")
            self.set_status("已清空")

        def closeEvent(self, event) -> None:
            self.settings.setValue("geometry", self.saveGeometry())
            self.settings.setValue("template", self.template_edit.text())
            self.settings.setValue("output", self.output_edit.text())
            self.settings.setValue("group_regions", self.group_check.isChecked())
            self.settings.setValue("adblock", self.adblock_check.isChecked())
            super().closeEvent(event)

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("SFW Config Studio")
    app.setOrganizationName("SFW")
    app.setStyle("Fusion")
    window = StudioWindow()
    window.show()
    return app.exec()

def main() -> int:
    parser = argparse.ArgumentParser(description="Convert share links to the current SFW sing-box config")
    parser.add_argument("-i", "--input", type=Path, help="one share link per line; omit to open UI")
    parser.add_argument("-o", "--output", type=Path, default=Path("config.json"))
    parser.add_argument(
        "-t",
        "--template",
        type=Path,
        default=Path(__file__).resolve().with_name("example.config.json"),
        help="node-free template (default: example.config.json beside this script)",
    )
    parser.add_argument("--group-regions", action="store_true", help="create selector groups by region")
    parser.add_argument(
        "--no-adblock",
        action="store_true",
        help="disable the REIJI007 adblock rule-set",
    )
    args = parser.parse_args()
    if args.input is None:
        return launch_ui(args.template)
    try:
        nodes = parse_lines(args.input.read_text(encoding="utf-8-sig").splitlines())
        result = convert(
            load_template(args.template),
            nodes,
            group_regions=args.group_regions,
            enable_adblock=not args.no_adblock,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.output} with {len(nodes)} node(s)")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"conversion failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
