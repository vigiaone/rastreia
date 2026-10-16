from . import ghsa, kev, nvd

SOURCES = {"nvd": nvd.fetch, "kev": kev.fetch, "ghsa": ghsa.fetch}
