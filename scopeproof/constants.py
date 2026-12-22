"""Package-wide constants and curated port presets."""

from __future__ import annotations

TOOL_NAME = "ScopeProof"
VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
DEFAULT_USER_AGENT = "ScopeProof/1.0 (+authorized-security-assessment)"

LEGAL_NOTICE = (
    "ScopeProof is for authorized security testing only. You must own the target or have "
    "explicit, written permission to test it. Proof mode is check-gated, uses benign canary "
    "callbacks, and does not perform persistence, lateral movement, or post-exploitation."
)

# Nmap-style top 100 TCP ports: broad coverage without a full 65,535-port sweep.
TOP_100_PORTS: tuple[int, ...] = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
    6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000,
    32768, 49152, 49153, 49154, 49155, 49156, 49157,
)

_TOP_1000_EXTRAS: tuple[int, ...] = (
    1433, 1521, 1723, 2049, 2375, 2376, 3000, 3306, 3389, 5060, 5432, 5900, 5985, 5986,
    6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017,
)

TOP_1000_PORTS: tuple[int, ...] = tuple(sorted(set(range(1, 1025)) | set(_TOP_1000_EXTRAS)))

PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "top100": TOP_100_PORTS,
    "top1000": TOP_1000_PORTS,
    "all": tuple(range(1, 65536)),
    "web": (80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9090),
    "db": (1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017),
    "remote": (22, 23, 3389, 5900, 5985, 5986),
    "common": (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306,
               3389, 5432, 5900, 5985, 6379, 8080, 8443, 27017),
}

# HTTP-ish ports that receive a protocol probe even when they are not in the port preset.
HTTP_PROBE_PORTS = frozenset({80, 443, 3000, 5000, 5985, 5986, 8000, 8008, 8080, 8081,
                              8443, 8888, 9090, 9443})
TLS_PORTS = frozenset({443, 8443, 9443, 5986, 993, 995, 465, 636})

RANK_NAMES = {
    0: "Manual",
    100: "Low",
    200: "Average",
    300: "Normal",
    400: "Good",
    500: "Great",
    600: "Excellent",
}

# Keywords used to compare a Metasploit module's path/title/description to a fingerprinted product.
PRODUCT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "microsoft iis": ("iis", "internet information services"),
    "microsoft httpapi (http.sys)": ("http.sys", "httpapi"),
    "apache httpd": ("apache", "httpd"),
    "openssh": ("openssh", "ssh"),
    "samba": ("samba", "smb"),
    "vsftpd": ("vsftpd",),
    "proftpd": ("proftpd",),
    "pure-ftpd": ("pure-ftpd", "pureftpd"),
    "nginx": ("nginx",),
    "mysql": ("mysql",),
    "mariadb": ("mariadb", "mysql"),
    "postgresql": ("postgresql", "postgres"),
    "redis": ("redis",),
    "mongodb": ("mongodb", "mongo"),
    "elasticsearch": ("elasticsearch",),
    "postfix": ("postfix",),
    "exim": ("exim",),
    "sendmail": ("sendmail",),
    "microsoft smtp": ("smtp", "exchange"),
    "tomcat": ("tomcat",),
    "jetty": ("jetty",),
    "lighttpd": ("lighttpd",),
    "caddy": ("caddy",),
    "dropbear": ("dropbear",),
    "microsoft smb": ("smb", "samba", "netbios"),
    "microsoft rdp": ("rdp", "terminal services", "remote desktop"),
    "microsoft ftp": ("ftp", "iis"),
}

# Port-only fallbacks used when no banner is returned. Confidence stays "low".
PORT_SERVICE_HINTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "FTP"),
    22: ("ssh", "SSH"),
    23: ("telnet", "Telnet"),
    25: ("smtp", "SMTP"),
    53: ("dns", "DNS"),
    80: ("http", "HTTP"),
    110: ("pop3", "POP3"),
    111: ("rpcbind", "rpcbind"),
    135: ("msrpc", "Microsoft RPC"),
    139: ("netbios-ssn", "NetBIOS"),
    143: ("imap", "IMAP"),
    161: ("snmp", "SNMP"),
    389: ("ldap", "LDAP"),
    443: ("https", "HTTPS"),
    445: ("smb", "SMB"),
    465: ("smtps", "SMTPS"),
    587: ("smtp", "SMTP"),
    636: ("ldaps", "LDAPS"),
    993: ("imaps", "IMAPS"),
    995: ("pop3s", "POP3S"),
    1433: ("ms-sql", "Microsoft SQL Server"),
    1521: ("oracle", "Oracle TNS"),
    2049: ("nfs", "NFS"),
    2375: ("docker", "Docker API"),
    3306: ("mysql", "MySQL"),
    3389: ("rdp", "RDP"),
    5432: ("postgresql", "PostgreSQL"),
    5900: ("vnc", "VNC"),
    5985: ("winrm", "WinRM"),
    5986: ("winrm", "WinRM"),
    6379: ("redis", "Redis"),
    8000: ("http", "HTTP"),
    8008: ("http", "HTTP"),
    8080: ("http", "HTTP"),
    8081: ("http", "HTTP"),
    8443: ("https", "HTTPS"),
    8888: ("http", "HTTP"),
    9090: ("http", "HTTP"),
    9200: ("elasticsearch", "Elasticsearch"),
    11211: ("memcached", "Memcached"),
    27017: ("mongodb", "MongoDB"),
}
