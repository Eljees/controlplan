from __future__ import annotations

from enum import Enum
import re


class Kind(str, Enum):
    USER = "user"
    AGENT = "agent"
    ROLE = "role"
    CAPABILITY = "capability"
    COMMITMENT = "commitment"
    ARTIFACT = "artifact"
    SESSION = "session"
    COLLECTIVE = "collective"
    AUTHORIZATION = "authorization"


# Keep dots and underscores so capability:customer.read and capability:read_file
# match contract ids. Other punctuation still becomes a hyphen.
_SLUG = re.compile(r"[^a-z0-9._]+")


def slugify(name: str) -> str:
    slug = _SLUG.sub("-", name.strip().lower()).strip("-")
    if not slug:
        raise ValueError("id slug is empty")
    return slug


def make_id(kind: Kind, name: str) -> str:
    return f"{kind.value}:{slugify(name)}"


def parse_id(entity_id: str) -> tuple[Kind, str]:
    kind_str, sep, slug = entity_id.partition(":")
    if not sep or not slug:
        raise ValueError(f"invalid entity id: {entity_id!r}")
    return Kind(kind_str), slug
