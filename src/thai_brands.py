"""
Thai-market brand registry loader and candidate generator.

Loads config/brands_th.json (with safe built-in defaults) and exposes
`get_registry()` for discovery.py and main.py.
"""

import json
import os
from typing import Any, Dict, List, Optional, Set

from . import similarity as _sim

_DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "config",
    "brands_th.json",
)

_DEFAULT_KEYWORDS: List[str] = [
    "th", "thai", "thailand", "login", "signin", "verify", "secure",
    "official", "online", "support", "service", "app", "pay", "wallet",
    "account", "bank", "banking", "update", "confirm", "kyc", "otp",
    "pin", "claim", "refund", "vip", "portal", "help", "member",
]

_DEFAULT_TLDS: List[str] = [
    "com", "co.th", "th", "in.th", "net", "org",
    "top", "xyz", "vip", "shop", "online", "site",
]


class ThaiBrandRegistry:
    """Registry of Thai brands, official domains, aliases, and phishing keywords."""

    def __init__(self, config_path: str = _DEFAULT_CONFIG_PATH):
        self.config_path = config_path
        self.keywords: List[str] = list(_DEFAULT_KEYWORDS)
        self.tlds: List[str] = list(_DEFAULT_TLDS)
        self.brands: Dict[str, Dict[str, List[str]]] = {}
        self._domain_index: Dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        if not os.path.isfile(self.config_path):
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return

            if isinstance(data.get("keywords"), list) and data["keywords"]:
                self.keywords = [str(k).strip().lower() for k in data["keywords"] if k]
            if isinstance(data.get("tlds"), list) and data["tlds"]:
                self.tlds = [str(t).strip().lower().lstrip(".") for t in data["tlds"] if t]

            raw_brands = data.get("brands")
            if isinstance(raw_brands, dict):
                for key, entry in raw_brands.items():
                    if not isinstance(entry, dict):
                        continue
                    bkey = str(key).strip().lower()
                    official = [
                        str(d).strip().lower()
                        for d in (entry.get("official") or [])
                        if d
                    ]
                    aliases = [
                        str(a).strip().lower()
                        for a in (entry.get("aliases") or [])
                        if a
                    ]
                    thai_names = [
                        str(t).strip()
                        for t in (entry.get("thai_names") or [])
                        if t
                    ]
                    if bkey not in aliases:
                        aliases.insert(0, bkey)

                    self.brands[bkey] = {
                        "official": official,
                        "aliases": aliases,
                        "thai_names": thai_names,
                    }
                    for off in official:
                        reg = _sim.split_domain(off)["registrable"]
                        if reg:
                            self._domain_index[reg] = bkey
        except Exception:
            pass

    def profile_for(self, domain: str) -> Dict[str, Any]:
        """Return brand profile for any domain (falls back cleanly for unknown brands)."""
        parts = _sim.split_domain(domain)
        reg = parts["registrable"]
        stem = parts["label"]

        brand_key = self._domain_index.get(reg)
        if not brand_key and stem in self.brands:
            brand_key = stem

        if brand_key and brand_key in self.brands:
            entry = self.brands[brand_key]
            official = list(entry["official"])
            if reg and reg not in official:
                official.insert(0, reg)
            aliases = list(entry["aliases"])
            if stem and stem not in aliases:
                aliases.insert(0, stem)
            return {
                "brand": brand_key,
                "aliases": aliases,
                "official": official,
                "thai_names": list(entry["thai_names"]),
            }

        return {
            "brand": stem or reg,
            "aliases": [stem] if stem else [],
            "official": [reg] if reg else [],
            "thai_names": [],
        }

    def generate_candidates(
        self, domain: str, max_candidates: int = 300
    ) -> List[str]:
        """Generate alias x keyword x TLD x typo candidates for the brand."""
        profile = self.profile_for(domain)
        parts = _sim.split_domain(domain)
        primary_tld = parts["suffix"] or "com"
        official_set: Set[str] = {o.lower() for o in profile["official"]}

        aliases = [a for a in profile["aliases"] if a]
        if not aliases:
            return []

        # จัดลำดับ TLD ให้ครอบคลุมทั้ง TLD เดิม, .com, .co.th, .top, .xyz, .vip
        tlds: List[str] = []
        for t in [primary_tld, "com", "co.th", "th", "top", "xyz", "vip", "online", "site"]:
            if t and t not in tlds:
                tlds.append(t)

        ordered: List[str] = []
        seen: Set[str] = set()

        def _add(cand: str) -> bool:
            c = cand.lower().strip(".")
            if not c or c in seen:
                return False
            reg = _sim.split_domain(c)["registrable"]
            if c in official_set or reg in official_set:
                return False
            seen.add(c)
            ordered.append(c)
            return len(ordered) >= max_candidates

        # 1. Alias x TLD variations
        for alias in aliases[:5]:
            for t in tlds:
                if _add(f"{alias}.{t}"):
                    return ordered

        # 2. Alias x Keyword x top TLDs
        top_tlds = tlds[:3]
        for alias in aliases[:4]:
            for kw in self.keywords[:14]:
                for t in top_tlds:
                    if _add(f"{alias}-{kw}.{t}"):
                        return ordered
                    if _add(f"{kw}-{alias}.{t}"):
                        return ordered
                    if _add(f"{alias}{kw}.{t}"):
                        return ordered

        # 3. Single-edit fuzzing on aliases
        for alias in aliases[:3]:
            for fuzzed in _sim.fuzz_alias(alias):
                for t in tlds[:2]:
                    if _add(f"{fuzzed}.{t}"):
                        return ordered

        return ordered


_REGISTRY_SINGLETON: Optional[ThaiBrandRegistry] = None


def get_registry() -> ThaiBrandRegistry:
    """Return cached singleton ThaiBrandRegistry."""
    global _REGISTRY_SINGLETON
    if _REGISTRY_SINGLETON is None:
        _REGISTRY_SINGLETON = ThaiBrandRegistry()
    return _REGISTRY_SINGLETON