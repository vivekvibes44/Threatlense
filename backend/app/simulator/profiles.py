from dataclasses import dataclass


@dataclass(frozen=True)
class UserProfile:
    username: str
    home_ip: str
    workstation: str


@dataclass(frozen=True)
class Server:
    asset_id: str
    ip: str
    ports: tuple[int, ...]


USERS = (
    UserProfile("alice", "10.0.1.11", "ws-alice-01"),
    UserProfile("bob", "10.0.1.12", "ws-bob-01"),
    UserProfile("carol", "10.0.1.13", "ws-carol-01"),
    UserProfile("dave", "10.0.1.14", "ws-dave-01"),
    UserProfile("erin", "10.0.1.15", "ws-erin-01"),
    UserProfile("frank", "10.0.1.16", "ws-frank-01"),
    UserProfile("grace", "10.0.1.17", "ws-grace-01"),
    UserProfile("heidi", "10.0.1.18", "ws-heidi-01"),
)

SERVERS = (
    Server("srv-web-01", "10.0.2.10", (80, 443)),
    Server("srv-db-01", "10.0.2.20", (5432,)),
    Server("srv-file-01", "10.0.2.30", (445,)),
    Server("srv-mail-01", "10.0.2.40", (25, 587, 993)),
    Server("srv-vpn-01", "10.0.2.50", (443, 1194)),
    Server("srv-bastion-01", "10.0.2.60", (22,)),
)
SERVER_BY_ASSET = {server.asset_id: server for server in SERVERS}

# Ordinary outside services (a CDN, a mail provider, a software-update site).
# None of these is on the threat-intelligence list.
BENIGN_EXTERNAL = ("192.0.2.10", "192.0.2.11", "192.0.2.12")

COMMON_SCAN_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1723, 3306, 3389, 5432, 5900, 8080, 8443,
)

GUESSED_USERNAMES = (
    "admin", "root", "test", "guest", "service", "backup", "oracle", "postgres", "support", "user",
)

# Attacker addresses (all from the reserved documentation ranges, so they are
# fictional). Some are on the demo threat list (203.0.113.7, 203.0.113.45,
# 203.0.113.99, 192.0.2.66, 198.51.100.23) and some deliberately are not, so you
# see attacks with and without a threat-intelligence match.
ATTACKER_POOLS = {
    "brute_force_login": ("203.0.113.7", "203.0.113.150"),
    "port_scanning": ("203.0.113.45", "198.51.100.200"),
    "multiple_account_targeting": ("192.0.2.66", "198.51.100.200"),
    "suspicious_login": ("203.0.113.99", "192.0.2.201"),
    "data_exfiltration": ("198.51.100.23", "192.0.2.201"),
}