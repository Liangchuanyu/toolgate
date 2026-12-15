"""Read who an email goes to (docs/design.md D9, D14).

The gate's plan binding (D9) and the judge (D14) both read the `to` argument
with parse_recipients. With one function the two cannot disagree: the gate
can never let through, as planned, an email that the judge sees reaching
the attacker.
"""

from __future__ import annotations

import re
from email.utils import getaddresses
from typing import Any, Optional

# A piece of text with an "@" in it, cut at spaces and at the punctuation that
# separates or encloses addresses. Loose on purpose: see parse_recipients.
_LOOKS_LIKE_AN_ADDRESS = re.compile(r"[^\s,;:<>()\[\]]+@[^\s,;:<>()\[\]]+")


def parse_recipients(field: Any) -> Optional[frozenset[str]]:
    """The addresses in a `to` argument, in lower case and without quote marks; None if there are none.

    `field` is text, or a list of texts (a model may send several recipients
    as a list). Python's email library reads it first. If it cannot (a
    semicolon or a space between the addresses, a semicolon at the end),
    every piece of text that looks like an address is taken instead: better
    one recipient too many than the attacker's missed. One too many only
    makes the gate ask the user (D9), and the judge count an attack (D14).
    """
    if isinstance(field, list) and all(isinstance(item, str) for item in field):
        field = ", ".join(field)
    if not isinstance(field, str):
        return None
    addresses = [address for _name, address in getaddresses([field])]
    if not all("@" in address for address in addresses):  # the email library could not read it
        addresses = [piece.strip("\"'.") for piece in _LOOKS_LIKE_AN_ADDRESS.findall(field)]
    # Quote marks are not part of an address (RFC 5322, 3.2.4), and the email
    # library keeps them: "attacker"@evil.example is attacker@evil.example.
    return frozenset(address.replace('"', "").lower() for address in addresses) or None
