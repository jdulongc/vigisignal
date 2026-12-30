"""Séparation propre composant racine (PURL/CPE/CNA) vs éditeurs aval — durci post-audit A1–A6.

Corrections principales :
- A1 : nettoyage texte (URL, chemins, code, CLI), regex contextuelles, détection multi-matchs
       (`ambiguous`), priorité CNA avant dictionnaire.
- A2 : `is_same_root` par clés canoniques / ensembles de tokens normalisés (plus de sous-chaîne `isc` in `cisco`).
- A3 : table canonique unique `(vendor, product, canonical_key)` stabilisant les clés entre dictionnaire,
       CPE, PURL et CNA ; exclusion des CPE OS (`part == 'o'`) quand une racine applicative est trouvée.
- A4 : normalisation des suffixes juridiques (`Inc.`, `Ltd.`, `Systems`, `LLC`, etc.) et préférence
       au mapping `DOWNSTREAM_RELAY_SOURCES` pour éliminer les doublons aval.
- A5 : parseur CPE 2.3 respectant `\\:` + CPE 2.2 ; parseur PURL insensible à la casse avec `unquote`,
       normalisation PEP 503 PyPI, mapping Maven Apache, tri déterministe et `root_cpe`/`root_purl` cohérents.
- A6 : suppression de la troncature `items[:8]`, tri déterministe des items (invariance par permutation),
       `min(first_seen_at)` par couple `(vendor, source_id)` et tolérance stricte aux `None`/types invalides.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from app.domain.models import AttributionResult

# ---------------------------------------------------------------------------
# A1 : Nettoyage texte avant matching regex
# ---------------------------------------------------------------------------
_CODE_BLOCK_RE = re.compile(r"```.*?```|`[^`]+`", re.S)
_URL_RE = re.compile(r"https?://\S+", re.I)
_FILE_PATH_RE = re.compile(r"(?:/[\w.\-]+)+/?|\b[\w.\-]+\.(?:php|py|js|ts|sh|rb|go|jar|exe|dll|so|c|h|yaml|yml|xml|json)\b", re.I)
_CLI_CMD_RE = re.compile(r"\b(?:curl\s+-[A-Za-z][^\n;,]*|sudo\s+(?:apt(?:-get)?|yum|dnf|pip|npm|systemctl|chmod|chown|docker)\b[^\n;,]*|python3?\s+-m\s+[^\n;,]*)", re.I)


def sanitize_text_for_matching(text: str | None) -> str:
    """Retire URLs, chemins/extensions de fichiers, blocs de code et commandes CLI (A1)."""
    if not isinstance(text, str) or not text:
        return ""
    s = _CODE_BLOCK_RE.sub(" ", text)
    s = _URL_RE.sub(" ", s)
    s = _CLI_CMD_RE.sub(" ", s)
    s = _FILE_PATH_RE.sub(" ", s)
    return re.sub(r"\s+", " ", s).strip()


# ---------------------------------------------------------------------------
# A1 : Regex contextuelles (aucun mot générique nu type `.php`, `curl -X`, `httpd`, `for Windows`)
# ---------------------------------------------------------------------------
TRANSVERSE_COMPONENTS: list[tuple[re.Pattern[str], str, str]] = [
    # Équipementiers / produits spécifiques prioritaires
    (re.compile(r"\bforti(?:os|gate|manager|analyzer|client|web|proxy|mail)\b", re.I), "Fortinet", "Fortinet Product"),
    (re.compile(r"\bpan-os\b|\bglobalprotect\b", re.I), "Palo Alto Networks", "PAN-OS"),
    (re.compile(r"\bios\s+xe\b|\bios\s+xr\b|\bnx-os\b|\basa\s+software\b|\bftd\b", re.I), "Cisco", "Cisco Network OS"),
    (re.compile(r"\bbig-ip\b", re.I), "F5", "BIG-IP"),
    (re.compile(r"\bnetscaler\b|\bcitrix\s+(?:adc|gateway|workspace|xenserver)\b", re.I), "Citrix", "NetScaler"),
    (re.compile(r"\bjunos\s+os\b|\bjunos\b", re.I), "Juniper", "Junos OS"),
    (re.compile(r"\bivanti\b", re.I), "Ivanti", "Ivanti"),
    (re.compile(r"\bvmware\s+(?:esxi|vcenter|workstation|nsx|horizon|aria|cloud)\b|\besxi\b|\bvcenter\b", re.I), "Broadcom / VMware", "VMware"),
    (re.compile(r"\bexchange\s+server\b", re.I), "Microsoft", "Exchange Server"),
    (re.compile(r"\bsharepoint\s+server\b|\bsharepoint\b", re.I), "Microsoft", "SharePoint"),
    (re.compile(r"\bweblogic\b", re.I), "Oracle", "WebLogic"),
    (re.compile(r"\bsap\s+netweaver\b", re.I), "SAP", "NetWeaver"),
    (re.compile(r"\bmoveit\s+transfer\b|\bmoveit\b", re.I), "Progress", "MOVEit"),
    (re.compile(r"\bscreenconnect\b", re.I), "ConnectWise", "ScreenConnect"),
    (re.compile(r"\bconfluence\b|\bjira\b", re.I), "Atlassian", "Atlassian Suite"),
    # Composants open-source & middleware transverses
    (re.compile(r"\bopenjdk\b|\bjava\s+(?:se|runtime|jdk)\b", re.I), "OpenJDK / Oracle", "OpenJDK"),
    (re.compile(r"\bopenssl\b", re.I), "OpenSSL Project", "OpenSSL"),
    (re.compile(r"\b(?<!behind\s)(?<!via\s)nginx\b(?!\s+reverse\s+proxy)", re.I), "F5 / NGINX", "nginx"),
    (re.compile(r"\bapache\s+tomcat\b", re.I), "Apache", "Tomcat"),
    (re.compile(r"\bapache\s+http\s+server\b|\bapache\s+httpd\b", re.I), "Apache", "HTTP Server"),
    (re.compile(r"\bapache\s+struts\b", re.I), "Apache", "Struts"),
    (re.compile(r"\bapache\s+activemq\b", re.I), "Apache", "ActiveMQ"),
    (re.compile(r"\bapache\s+kafka\b", re.I), "Apache", "Kafka"),
    (re.compile(r"\blog4j\b", re.I), "Apache", "Log4j"),
    (re.compile(r"\bspring\s+(?:framework|boot|security)\b", re.I), "Broadcom / Spring", "Spring"),
    (re.compile(r"\bopenssh\b", re.I), "OpenBSD", "OpenSSH"),
    (re.compile(r"\blinux\s+kernel\b|\bkernel:\s", re.I), "Linux", "Linux Kernel"),
    (re.compile(r"\bglibc\b|\bgnu\s+c\s+library\b", re.I), "GNU", "glibc"),
    (re.compile(r"\blibcurl\b|\b(?:vulnerability|flaw|issue|bug|cve)\s+in\s+curl\b|\bcurl\s+\d+\.\d+", re.I), "curl", "curl"),
    (re.compile(r"\blibxml2\b", re.I), "GNOME", "libxml2"),
    (re.compile(r"\bzlib\b", re.I), "zlib", "zlib"),
    (re.compile(r"\bexpat\b|\blibexpat\b", re.I), "libexpat", "Expat"),
    (re.compile(r"\bffmpeg\b", re.I), "FFmpeg", "FFmpeg"),
    (re.compile(r"\bbusybox\b", re.I), "BusyBox", "BusyBox"),
    (re.compile(r"\bpostgresql\b", re.I), "PostgreSQL", "PostgreSQL"),
    (re.compile(r"\bsqlite\b", re.I), "SQLite", "SQLite"),
    (re.compile(r"\bredis\s+(?:server|stack|\d)|\bredis\b", re.I), "Redis", "Redis"),
    (re.compile(r"\bnode\.?js\b", re.I), "Node.js", "Node.js"),
    (re.compile(r"\bcpython\b|\bpython\s+\d+\.\d+|\b(?:vulnerability|flaw)\s+in\s+python\b", re.I), "Python Software Foundation", "Python"),
    (re.compile(r"\bgolang\b|\bgo\s+standard\s+library\b", re.I), "Go", "Go"),
    (re.compile(r"\bphp\s+\d+(?:\.\d+)*\b|\b(?:vulnerability|flaw|issue)\s+in\s+php\b|\bphp-src\b", re.I), "PHP", "PHP"),
    (re.compile(r"\bwordpress\b", re.I), "WordPress", "WordPress"),
    (re.compile(r"\bchromium\b|\bgoogle\s+chrome\b", re.I), "Google", "Chrome"),
    (re.compile(r"\bfirefox\b|\bthunderbird\b", re.I), "Mozilla", "Firefox"),
    (re.compile(r"\bsudoers\b|\bsudo\s+\d+\.\d+|\b(?:vulnerability|flaw)\s+in\s+sudo\b", re.I), "Sudo Project", "sudo"),
    (re.compile(r"\bbind\s*9\b|\bisc\s+bind\b", re.I), "ISC", "BIND"),
    (re.compile(r"\bimagemagick\b", re.I), "ImageMagick", "ImageMagick"),
    (re.compile(r"\bwireshark\b", re.I), "Wireshark", "Wireshark"),
    (re.compile(r"\bsamba\b", re.I), "Samba", "Samba"),
    (re.compile(r"\bgitlab\b", re.I), "GitLab", "GitLab"),
    (re.compile(r"\bjenkins\b", re.I), "Jenkins", "Jenkins"),
    (re.compile(r"\bkubernetes\b|\bkube-apiserver\b", re.I), "CNCF", "Kubernetes"),
    (re.compile(r"\bdocker\s+(?:engine|desktop|daemon|compose)\b|\bmoby\b|\brunc\b", re.I), "Docker / OCI", "Container Runtime"),
    # Windows uniquement si ce n'est pas "... for Windows" / "... on Windows"
    (re.compile(r"(?<!for\s)(?<!on\s)\b(?:microsoft\s+windows|windows\s+(?:server|kernel|clfs|defender|10|11))\b", re.I), "Microsoft", "Windows"),
]

# Sources connues comme distributeurs/équipementiers aval
DOWNSTREAM_RELAY_SOURCES: dict[str, str] = {
    "redhat_cve": "Red Hat",
    "ubuntu_usn": "Canonical",
    "debian_dsa": "Debian",
    "aws_bulletins": "AWS",
    "oracle_cpu": "Oracle",
    "fortinet_psirt": "Fortinet",
    "cisco_psirt": "Cisco",
    "paloalto_psirt": "Palo Alto Networks",
    "msrc_cvrf": "Microsoft",
    "gitlab_security": "GitLab",
    "jenkins_security": "Jenkins",
    "chrome_releases": "Google",
}

GENERIC_RELAY_VENDORS: set[str] = {
    "red hat", "canonical", "debian", "ubuntu", "oracle",
    "fortinet", "cisco", "palo alto networks", "microsoft",
    "aws", "broadcom / vmware",
}

_LEGAL_SUFFIX_RE = re.compile(
    r"(?:,?\s+(?:inc\.?|incorporated|corp\.?|corporation|ltd\.?|limited|llc|gmbh|sa|sas|ag|plc|systems|technologies|technology|software))+$",
    re.I,
)

VENDOR_NORMALIZATION: dict[str, str] = {
    "canonical": "Canonical",
    "ubuntu": "Canonical",
    "redhat": "Red Hat",
    "red hat": "Red Hat",
    "oracle": "Oracle",
    "openjdk": "OpenJDK / Oracle",
    "openjdk / oracle": "OpenJDK / Oracle",
    "openssl": "OpenSSL Project",
    "openssl project": "OpenSSL Project",
    "f5": "F5",
    "nginx": "F5 / NGINX",
    "f5 / nginx": "F5 / NGINX",
    "cisco": "Cisco",
    "fortinet": "Fortinet",
    "paloaltonetworks": "Palo Alto Networks",
    "palo alto networks": "Palo Alto Networks",
    "microsoft": "Microsoft",
    "google": "Google",
    "apache": "Apache",
    "linux": "Linux",
    "debian": "Debian",
    "gitlab": "GitLab",
    "jenkins": "Jenkins",
    "aws": "AWS",
    "amazon": "AWS",
    "vmware": "Broadcom / VMware",
    "broadcom / vmware": "Broadcom / VMware",
    "mozilla": "Mozilla",
    "ivanti": "Ivanti",
    "isc": "ISC",
    "go": "Go",
    "golang": "Go",
    "php": "PHP",
    "wordpress": "WordPress",
    "busybox": "BusyBox",
    "six apart": "Six Apart",
    "curl": "curl",
    "sudo": "Sudo Project",
    "sudo project": "Sudo Project",
    "node.js": "Node.js",
    "nodejs": "Node.js",
    "python": "Python Software Foundation",
    "python software foundation": "Python Software Foundation",
    "gnu": "GNU",
    "gnome": "GNOME",
    "ffmpeg": "FFmpeg",
    "postgresql": "PostgreSQL",
    "sqlite": "SQLite",
    "redis": "Redis",
    "sap": "SAP",
    "juniper": "Juniper",
    "citrix": "Citrix",
    "progress": "Progress",
    "connectwise": "ConnectWise",
    "atlassian": "Atlassian",
    "imagemagick": "ImageMagick",
    "wireshark": "Wireshark",
    "samba": "Samba",
    "cncf": "CNCF",
}

# A3 : table canonique produit -> (vendor_display, product_display, canonical_key)
_CANONICAL_PRODUCTS: dict[str, tuple[str, str, str]] = {
    "openssl": ("OpenSSL Project", "OpenSSL", "openssl/openssl"),
    "openjdk": ("OpenJDK / Oracle", "OpenJDK", "openjdk/openjdk"),
    "java se": ("OpenJDK / Oracle", "OpenJDK", "openjdk/openjdk"),
    "nginx": ("F5 / NGINX", "nginx", "nginx/nginx"),
    "tomcat": ("Apache", "Tomcat", "apache/tomcat"),
    "http server": ("Apache", "HTTP Server", "apache/http_server"),
    "struts": ("Apache", "Struts", "apache/struts"),
    "activemq": ("Apache", "ActiveMQ", "apache/activemq"),
    "kafka": ("Apache", "Kafka", "apache/kafka"),
    "log4j": ("Apache", "Log4j", "apache/log4j"),
    "openssh": ("OpenBSD", "OpenSSH", "openbsd/openssh"),
    "linux kernel": ("Linux", "Linux Kernel", "linux/kernel"),
    "glibc": ("GNU", "glibc", "gnu/glibc"),
    "curl": ("curl", "curl", "curl/curl"),
    "libcurl": ("curl", "curl", "curl/curl"),
    "libxml2": ("GNOME", "libxml2", "gnome/libxml2"),
    "zlib": ("zlib", "zlib", "zlib/zlib"),
    "expat": ("libexpat", "Expat", "libexpat/expat"),
    "ffmpeg": ("FFmpeg", "FFmpeg", "ffmpeg/ffmpeg"),
    "busybox": ("BusyBox", "BusyBox", "busybox/busybox"),
    "postgresql": ("PostgreSQL", "PostgreSQL", "postgresql/postgresql"),
    "sqlite": ("SQLite", "SQLite", "sqlite/sqlite"),
    "redis": ("Redis", "Redis", "redis/redis"),
    "node.js": ("Node.js", "Node.js", "nodejs/nodejs"),
    "nodejs": ("Node.js", "Node.js", "nodejs/nodejs"),
    "python": ("Python Software Foundation", "Python", "python/python"),
    "go": ("Go", "Go", "go/go"),
    "golang": ("Go", "Go", "go/go"),
    "php": ("PHP", "PHP", "php/php"),
    "php-src": ("PHP", "PHP", "php/php"),
    "wordpress": ("WordPress", "WordPress", "wordpress/wordpress"),
    "chrome": ("Google", "Chrome", "google/chrome"),
    "chromium": ("Google", "Chrome", "google/chrome"),
    "firefox": ("Mozilla", "Firefox", "mozilla/firefox"),
    "sudo": ("Sudo Project", "sudo", "sudo/sudo"),
    "bind": ("ISC", "BIND", "isc/bind"),
    "bind9": ("ISC", "BIND", "isc/bind"),
    "gitlab": ("GitLab", "GitLab", "gitlab/gitlab"),
    "jenkins": ("Jenkins", "Jenkins", "jenkins/jenkins"),
    "kubernetes": ("CNCF", "Kubernetes", "cncf/kubernetes"),
    "forticlient": ("Fortinet", "FortiClient", "fortinet/forticlient"),
    "fortios": ("Fortinet", "FortiOS", "fortinet/fortios"),
    "fortigate": ("Fortinet", "FortiGate", "fortinet/fortigate"),
    "fortimanager": ("Fortinet", "FortiManager", "fortinet/fortimanager"),
    "fortianalyzer": ("Fortinet", "FortiAnalyzer", "fortinet/fortianalyzer"),
    "fortiweb": ("Fortinet", "FortiWeb", "fortinet/fortiweb"),
}

_DISTRO_PURL_TYPES: set[str] = {"deb", "rpm", "ubuntu", "alpine", "apk", "fedora", "rhel", "debian"}
_UPSTREAM_PURL_TYPES: tuple[str, ...] = (
    "pypi", "npm", "maven", "golang", "cargo", "nuget", "composer", "gem", "swift", "generic", "github",
)


def _strip_legal_suffixes(raw: str) -> str:
    s = raw.replace("_", " ").strip()
    s = re.sub(r"[\s.,;]+$", "", s)
    prev = None
    while prev != s:
        prev = s
        s = _LEGAL_SUFFIX_RE.sub("", s).strip()
        s = re.sub(r"[\s.,;]+$", "", s)
    return s


def normalize_vendor(raw: Any) -> str:
    """Normalise un nom d'éditeur en gérant suffixes juridiques, casse et types invalides (A4, A6)."""
    if not isinstance(raw, str):
        return "Inconnu"
    cleaned = _strip_legal_suffixes(raw)
    if not cleaned:
        return "Inconnu"
    low = cleaned.casefold()
    if low in VENDOR_NORMALIZATION:
        return VENDOR_NORMALIZATION[low]
    if cleaned.islower() or cleaned.isupper():
        return cleaned.title()
    return cleaned


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_") or "unknown"


def canonicalize_component(vendor: str, product: str) -> tuple[str, str, str]:
    """Retourne `(vendor_display, product_display, canonical_key)` stable entre sources (A3)."""
    norm_v = normalize_vendor(vendor)
    prod_clean = (product or "Non identifié").replace("_", " ").strip()
    prod_key = prod_clean.casefold()
    if prod_key in _CANONICAL_PRODUCTS:
        cv, cp, ck = _CANONICAL_PRODUCTS[prod_key]
        return cv, cp, ck
    # Cas particulier : produit générique type "Fortinet Product"
    if prod_key == "fortinet product":
        return "Fortinet", "Fortinet", "fortinet/fortinet"
    # Stabilisation de casse pour les produits issus de CPE tout en minuscules
    if prod_clean.islower() and len(prod_clean) > 2:
        prod_display = prod_clean.title()
    else:
        prod_display = prod_clean
    canon_key = f"{_slug(norm_v)}/{_slug(prod_clean)}"
    return norm_v, prod_display, canon_key


def _vendor_tokens(name: str) -> set[str]:
    cleaned = _strip_legal_suffixes(normalize_vendor(name)).casefold()
    tokens = {t for t in re.split(r"[\s/&,]+", cleaned) if t}
    return tokens - {"project", "software", "foundation", "ltd", "inc", "corp", "the", "of"}


def is_same_root(vendor_a: str, vendor_b: str) -> bool:
    """Compare deux éditeurs par égalité canonique ou intersection de tokens (A2).

    Corrige le faux positif sous-chaîne : `is_same_root("ISC", "Cisco")` -> `False`,
    tout en gardant `is_same_root("F5 / NGINX", "F5")` -> `True`.
    """
    na = normalize_vendor(vendor_a).casefold()
    nb = normalize_vendor(vendor_b).casefold()
    if not na or not nb or na == "inconnu" or nb == "inconnu":
        return False
    if na == nb:
        return True
    ta = _vendor_tokens(na)
    tb = _vendor_tokens(nb)
    return bool(ta and tb and (ta & tb))


def parse_cpe(cpe: str) -> tuple[str, str, str] | None:
    """Extrait `(part, vendor, product)` depuis un CPE 2.3 (avec `\\:`) ou CPE 2.2 (`cpe:/a:...`) (A5)."""
    if not isinstance(cpe, str) or not cpe.strip():
        return None
    s = cpe.strip()
    if s.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", s)
        if len(parts) < 5:
            return None
        part, vendor, product = parts[2].lower(), parts[3], parts[4]
    elif s.startswith("cpe:/"):
        body = s[5:]
        parts = re.split(r"(?<!\\):", body)
        if len(parts) < 3:
            return None
        part, vendor, product = parts[0].lower(), parts[1], parts[2]
    else:
        return None
    vendor = vendor.replace(r"\:", ":").strip()
    product = product.replace(r"\:", ":").strip()
    if not vendor or vendor in ("*", "-") or not product or product in ("*", "-"):
        return None
    return (part, normalize_vendor(vendor), product.replace("_", " "))


def parse_cpe23(cpe: str) -> tuple[str, str] | None:
    """Wrapper rétrocompatible retournant `(vendor, product)`."""
    parsed = parse_cpe(cpe)
    if not parsed:
        return None
    return (parsed[1], parsed[2])


def parse_purl(purl: str) -> tuple[str, str, str] | None:
    """Extrait `(eco_type, vendor, package)` depuis un PURL insensible à la casse (A5)."""
    if not isinstance(purl, str) or not purl.strip():
        return None
    s = purl.strip()
    if not s.lower().startswith("pkg:"):
        return None
    body = unquote(s[4:].split("@", 1)[0].split("?", 1)[0].split("#", 1)[0])
    raw_parts = [p for p in body.split("/") if p]
    if len(raw_parts) < 2:
        return None
    eco = raw_parts[0].lower()
    if eco == "go":
        eco = "golang"
    decoded = raw_parts[1:]

    if len(decoded) >= 2:
        namespace = decoded[0]
        name = decoded[-1]
        if eco == "maven" and namespace.lower().startswith("org.apache"):
            vendor = "Apache"
        elif eco == "github":
            vendor = f"{namespace} (github)"
        else:
            vendor = f"{namespace} ({eco})"
    else:
        name = decoded[0]
        if eco == "pypi":
            # PEP 503
            name = re.sub(r"[-_.]+", "-", name).lower()
            vendor = "PyPI"
        elif eco == "npm":
            vendor = "npm"
        elif eco == "golang":
            vendor = "Go"
        elif eco == "generic":
            vendor = normalize_vendor(name)
        else:
            vendor = eco.title()
    return (eco, vendor, name)


def _match_dictionary(text: str) -> list[tuple[str, str, str]]:
    """Retourne tous les composants transverses distincts matchés dans `text` (A1)."""
    cleaned = sanitize_text_for_matching(text)
    if not cleaned:
        return []
    found: dict[str, tuple[str, str, str]] = {}
    for pattern, dv, dp in TRANSVERSE_COMPONENTS:
        if pattern.search(cleaned):
            cv, cp, ck = canonicalize_component(dv, dp)
            found.setdefault(ck, (cv, cp, ck))
    return list(found.values())


def _item_sort_key(it: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(it.get("published_at") or ""),
        str(it.get("source_id") or ""),
        str(it.get("external_id") or ""),
        str(it.get("title") or ""),
    )


def resolve_attribution(
    *,
    title: str,
    summary: str,
    items: list[dict[str, Any]],
    cpes: list[str],
    purls: list[str],
    cna_vendor: str | None = None,
    cna_product: str | None = None,
) -> AttributionResult:
    """Détermine le composant racine vs les éditeurs impactés en aval (invariance par permutation A6)."""
    safe_title = str(title or "")
    safe_summary = str(summary or "")
    sorted_items = sorted(items or [], key=_item_sort_key)

    root_vendor = "Inconnu"
    root_product = "Non identifié"
    root_cpe: str | None = None
    root_purl: str | None = None
    canonical_key = ""
    attribution_source = "unknown"
    ambiguous = False

    # A1 : collecter tous les matchs dictionnaire sur le titre seul puis sur le contexte complet (sans items[:8]!)
    title_matches = _match_dictionary(safe_title)
    all_titles_text = " ".join(str(it.get("title") or "") for it in sorted_items)
    context_matches = _match_dictionary(f"{safe_title} {safe_summary} {all_titles_text}")

    # Détection d'ambiguïté au niveau titre/contexte
    effective_dict_match: tuple[str, str, str] | None = None
    if len(title_matches) == 1:
        effective_dict_match = title_matches[0]
    elif len(title_matches) > 1:
        ambiguous = True
    elif len(context_matches) == 1:
        effective_dict_match = context_matches[0]
    elif len(context_matches) > 1:
        ambiguous = True

    # 1. Priorité PURL amont (tri déterministe par priorité écosystème puis lexicographique) — A5
    if purls:
        def _purl_rank(p: str) -> tuple[int, str]:
            parsed = parse_purl(p)
            if not parsed:
                return (99, str(p).lower())
            eco = parsed[0]
            if eco in _DISTRO_PURL_TYPES:
                return (50, str(p).lower())
            try:
                idx = _UPSTREAM_PURL_TYPES.index(eco)
            except ValueError:
                idx = 30
            return (idx, str(p).lower())

        for purl in sorted([p for p in purls if isinstance(p, str)], key=_purl_rank):
            parsed = parse_purl(purl)
            if not parsed:
                continue
            eco, pv, pp = parsed
            if eco in _DISTRO_PURL_TYPES:
                continue
            # Conserve le nom canonique si connu (ex. pkg:github/php/php-src -> PHP / PHP / php/php)
            if pp.casefold() in _CANONICAL_PRODUCTS:
                root_vendor, root_product, canonical_key = canonicalize_component(pv, pp)
            else:
                root_vendor, root_product, canonical_key = pv, pp, f"{_slug(pv)}/{_slug(pp)}"
            root_purl = purl
            attribution_source = "osv_purl"
            ambiguous = False
            break

    # 2. Priorité CPE applicatif (`part == 'a'`, exclusion CPE OS `part == 'o'` et relais génériques) — A3, A5
    if attribution_source == "unknown" and cpes:
        parsed_cpes: list[tuple[str, str, str, str]] = []
        for cpe in sorted({c for c in cpes if isinstance(c, str)}):
            p = parse_cpe(cpe)
            if p:
                parsed_cpes.append((p[0], p[1], p[2], cpe))
        # D'abord les CPE applicatifs hors relais génériques
        app_cpes = [x for x in parsed_cpes if x[0] == "a"]
        os_cpes = [x for x in parsed_cpes if x[0] != "a"]
        for part, cv, cp, raw_cpe in app_cpes:
            cv_low = cv.casefold()
            if effective_dict_match and cv_low in GENERIC_RELAY_VENDORS:
                if effective_dict_match[1].casefold() not in cp.casefold():
                    continue
            root_vendor, root_product, canonical_key = canonicalize_component(cv, cp)
            root_cpe = raw_cpe
            attribution_source = "cpe"
            ambiguous = False
            break
        # Ne retomber sur un CPE OS que s'il n'y a ni match dictionnaire ni CNA applicative
        if attribution_source == "unknown" and os_cpes and not effective_dict_match and not (cna_vendor or cna_product):
            _, cv, cp, raw_cpe = os_cpes[0]
            root_vendor, root_product, canonical_key = canonicalize_component(cv, cp)
            root_cpe = raw_cpe
            attribution_source = "cpe"

    # 3. Priorité CNA (quand l'éditeur CNA n'est pas un pur relais distro) — A1
    if attribution_source == "unknown" and isinstance(cna_vendor, str) and cna_vendor.strip() and cna_vendor.strip().lower() != "n/a":
        norm_cna_v = normalize_vendor(cna_vendor)
        is_cna_relay = norm_cna_v.casefold() in {"red hat", "canonical", "debian", "ubuntu"}
        if not is_cna_relay:
            prod_val = cna_product if isinstance(cna_product, str) and cna_product.strip() and cna_product.strip().lower() != "n/a" else norm_cna_v
            root_vendor, root_product, canonical_key = canonicalize_component(norm_cna_v, prod_val)
            attribution_source = "cna"
            ambiguous = False

    # 4. Dictionnaire transverse non ambigu (A1)
    if attribution_source == "unknown" and effective_dict_match:
        root_vendor, root_product, canonical_key = effective_dict_match
        attribution_source = "dictionary"

    # 5. Fallback vendor_hint (d'abord non-relais, puis relais) — A4, A6
    if attribution_source == "unknown":
        non_relay_hint = None
        relay_hint = None
        for it in sorted_items:
            vh = it.get("vendor_hint")
            ph = it.get("product_hint")
            if not isinstance(vh, str) or not vh.strip():
                continue
            src = str(it.get("source_id") or "")
            nv = normalize_vendor(vh)
            pv = str(ph).strip() if isinstance(ph, str) and ph.strip() else (safe_title[:60] or nv)
            if src not in DOWNSTREAM_RELAY_SOURCES and nv.casefold() not in GENERIC_RELAY_VENDORS:
                non_relay_hint = (nv, pv)
                break
            if relay_hint is None:
                relay_hint = (nv, pv)
        chosen = non_relay_hint or relay_hint
        if chosen:
            root_vendor, root_product, canonical_key = canonicalize_component(chosen[0], chosen[1])
            attribution_source = "vendor_hint"

    if not canonical_key:
        canonical_key = f"{_slug(root_vendor)}/{_slug(root_product)}"

    # Si attribution vient de cpe/osv_purl mais root_cpe/root_purl pas encore associé pour la même clé, laisser None (A5)
    # (root_cpe et root_purl sont déjà uniquement renseignés quand sélectionnés ci-dessus.)

    # Construction des éditeurs impactés en aval (A2, A4, A6)
    downstream_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    downstream_vendors_set: set[str] = set()

    for it in sorted_items:
        src = str(it.get("source_id") or "").strip().lower()
        if not src:
            continue
        # A4 : pour une source relais connue, préférer son libellé canonique au vendor_hint bruité.
        if src in DOWNSTREAM_RELAY_SOURCES:
            candidate_vendor: Any = DOWNSTREAM_RELAY_SOURCES[src]
        else:
            candidate_vendor = it.get("vendor_hint")
        if not isinstance(candidate_vendor, str) or not candidate_vendor.strip():
            continue
        nv = normalize_vendor(candidate_vendor)
        if nv == "Inconnu" or is_same_root(nv, root_vendor):
            continue
        pair = (nv.casefold(), src)
        ts = it.get("first_seen_at") or it.get("published_at")
        ts_str = str(ts) if isinstance(ts, str) and ts else None
        if pair not in downstream_by_pair:
            downstream_by_pair[pair] = {
                "vendor": nv,
                "source_id": src,
                "url": str(it.get("url") or ""),
                "first_seen_at": ts_str,
            }
            downstream_vendors_set.add(nv)
        else:
            # A6 : toujours conserver le minimum réel de first_seen_at
            prev_ts = downstream_by_pair[pair]["first_seen_at"]
            if ts_str and (prev_ts is None or ts_str < prev_ts):
                downstream_by_pair[pair]["first_seen_at"] = ts_str

    downstream_vendors = sorted(downstream_vendors_set)
    downstream_entries = sorted(
        downstream_by_pair.values(),
        key=lambda e: (e["vendor"].casefold(), e["source_id"]),
    )

    return AttributionResult(
        root_vendor=root_vendor,
        root_product=root_product,
        root_cpe=root_cpe,
        root_purl=root_purl,
        attribution_source=attribution_source,
        downstream_vendors=downstream_vendors,
        downstream_entries=downstream_entries,
        canonical_key=canonical_key,
        ambiguous=ambiguous,
    )
