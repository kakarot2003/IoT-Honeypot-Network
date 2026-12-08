"""Country / ASN enrichment for attacker IPs.

Uses MaxMind GeoLite2 databases if they are present (free download after
registering at maxmind.com). Without them every IP resolves to "unknown", so the
rest of the pipeline still runs offline.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # optional dependency
    geoip2 = None

UNKNOWN = "unknown"


class GeoResolver:
    def __init__(self, city_db: Path | None = None, asn_db: Path | None = None):
        self._city = self._open(city_db)
        self._asn = self._open(asn_db)
        self.lookup = lru_cache(maxsize=65536)(self._lookup)

    @staticmethod
    def _open(path: Path | None):
        if geoip2 is None or path is None or not Path(path).exists():
            return None
        return geoip2.database.Reader(str(path))

    def _lookup(self, ip: str | None) -> tuple[str, str]:
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return UNKNOWN, UNKNOWN
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return "private", UNKNOWN

        country = asn = UNKNOWN
        if self._city is not None:
            try:
                country = self._city.city(str(addr)).country.iso_code or UNKNOWN
            except geoip2.errors.AddressNotFoundError:
                pass
        if self._asn is not None:
            try:
                asn = f"AS{self._asn.asn(str(addr)).autonomous_system_number}"
            except geoip2.errors.AddressNotFoundError:
                pass
        return country, asn
