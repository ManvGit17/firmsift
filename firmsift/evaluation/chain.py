"""The evaluation corpus as a release chain: one entry per image, oldest first (ADR 0009)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from firmsift.corpus import CorpusImage


class ChainError(Exception):
    """A corpus row that is neither an OpenWrt chain image nor the planted image."""


_OPENWRT = re.compile(r"^openwrt-(\d+\.\d+\.\d+)-ath79-generic-tplink_archer-c7-v2-")


@dataclass(frozen=True)
class Entry:
    image: CorpusImage
    label: str
    release: str | None  # OpenWrt release of the chain; None for the planted image
    key: tuple[int, ...]


def entries(corpus: Sequence[CorpusImage]) -> list[Entry]:
    out = []
    for img in corpus:
        m = _OPENWRT.match(img.name)
        if m:
            rel = m.group(1)
            out.append(
                Entry(
                    img, f"openwrt-{rel}-archer-c7-v2", rel, tuple(int(x) for x in rel.split("."))
                )
            )
        elif img.name.startswith("IoTGoat-"):
            out.append(Entry(img, "iotgoat-v1.0-rpi2", None, (999,)))
        else:
            raise ChainError(f"{img.name}: not an OpenWrt chain image or the planted image")
    return sorted(out, key=lambda e: e.key)
