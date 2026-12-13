import ipaddress
import re
from urllib.parse import urlsplit

from .models import Kind


def classify(value: str) -> tuple[Kind, str]:
    if "%" not in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            return ("ipv4" if address.version == 4 else "ipv6"), str(address)

    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in {32, 40, 64}:
        return "hash", value.lower()

    if value.lower().startswith(("http://", "https://")):
        try:
            parsed = urlsplit(value)
            if parsed.hostname and not any(char.isspace() for char in value):
                return "url", value
        except ValueError:
            pass
        return "invalid", ""

    try:
        domain = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return "invalid", ""
    labels = domain.split(".")
    label_pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (
        len(domain) <= 253
        and len(labels) >= 2
        and not labels[-1].isdigit()
        and all(re.fullmatch(label_pattern, label) for label in labels)
    ):
        return "domain", domain
    return "invalid", ""
