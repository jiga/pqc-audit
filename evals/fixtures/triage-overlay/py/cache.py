"""On-disk cache for rendered product pages."""
import hashlib
import os

CACHE_DIR = os.environ.get("PAGE_CACHE_DIR", "/var/cache/shop/pages")


def cache_key(url: str) -> str:
    return hashlib.md5(url.encode("utf-8")).hexdigest()


def cache_path(url: str) -> str:
    return os.path.join(CACHE_DIR, cache_key(url) + ".html")
