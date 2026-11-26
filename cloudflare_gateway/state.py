"""Local cache and GitHub Actions housekeeping helpers.

The cache keeps track of Cloudflare list/rule ids, the domains in each list
(forward mapping), the reverse mapping, and a hash of the desired domain set
per prefix so unchanged syncs can be skipped.

On disk the cache is split into small JSON files so that committing after
each Cloudflare API call stays cheap::

    cloudflare_cache/
        index.json                  # metadata, hashes, sync phase
        lists/<list_id>.json        # domains of one Cloudflare list
        desired/<prefix>.json       # desired domain set of one prefix

Every write is atomic (temp file + ``os.replace``), so an interrupted run can
never leave a truncated JSON behind. The in-memory ``Cache`` dict keeps the
original shape, so callers do not need to know about the on-disk layout.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Iterable, Optional

from .api import get_list_items, get_lists, get_rules
from .config import (
    CACHE_DESIRED_DIR,
    CACHE_DIR,
    CACHE_INDEX_FILE,
    CACHE_LISTS_DIR,
    GITHUB_REPOSITORY,
    IDS_PATTERN,
    LEGACY_CACHE_FILE,
)
from .github_api import GithubAPI

Cache = dict


def _empty_cache() -> Cache:
    return {
        "lists": [],
        "rules": [],
        "mapping": {},
        "domain_hashes": {},
        "reverse_mappings": {},
    }


def _safe_name(value: str) -> str:
    """Filesystem-safe, stable filename for a list id or a prefix."""
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in value)
    digest = hashlib.sha1(value.encode("utf-8")).hexdigest()[:8]
    return f"{safe}-{digest}"


def _list_path(list_id: str):
    return CACHE_LISTS_DIR / f"{_safe_name(list_id)}.json"


def _desired_path(prefix: str):
    return CACHE_DESIRED_DIR / f"{_safe_name(prefix)}.json"


def _read_json(path):
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError, UnicodeError):
        return None


def _atomic_write_json(path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("w", encoding="utf-8") as file:
        json.dump(value, file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(tmp, path)


def _remove_file(path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _hash_domains(domains: Iterable[str]) -> str:
    """Small integrity hash for one persisted list (not the sync hash)."""
    return hashlib.sha256(
        json.dumps(sorted(domains), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _prefix_domains(cache: Cache, prefix: str) -> set[str]:
    """Domains currently stored in Cloudflare for a prefix.

    Used when a previous run was interrupted: the remaining work is computed
    against what is really on Cloudflare instead of against a stale target.
    """
    ids = {
        lst["id"] for lst in cache.get("lists", []) if lst["name"].startswith(prefix)
    }
    domains: set[str] = set()
    for list_id in ids:
        domains.update(cache.get("mapping", {}).get(list_id, []))
    return domains


def _read_index() -> Optional[dict]:
    data = _read_json(CACHE_INDEX_FILE)
    return data if isinstance(data, dict) else None


def _read_cache() -> Cache:
    """Rebuild the in-memory cache from the split files, or from a legacy file."""
    index = _read_index()
    if index is not None:
        cache = _empty_cache()
        cache["lists"] = index.get("lists", [])
        cache["rules"] = index.get("rules", [])

        for lst in cache["lists"]:
            domains = _read_json(_list_path(lst["id"]))
            if domains is not None:
                cache["mapping"][lst["id"]] = domains

        for prefix, entry in index.get("domain_hashes", {}).items():
            cache["domain_hashes"][prefix] = {
                "hash": entry.get("hash"),
                "phase": entry.get("phase", "done"),
                "domains": _read_json(_desired_path(prefix)) or [],
            }

        # No need to persist the reverse mapping: it is cheap to rebuild once
        # per process, and excluding it removes a full copy of every domain
        # from every commit.
        for prefix in cache["domain_hashes"]:
            list_ids = [
                lst["id"] for lst in cache["lists"] if lst["name"].startswith(prefix)
            ]
            cache["reverse_mappings"][prefix] = build_reverse_mapping(
                cache, list_ids, prefix
            )
        return cache

    # Legacy single-file cache: migrate to the split layout on the next save.
    legacy = _read_json(LEGACY_CACHE_FILE)
    if isinstance(legacy, dict):
        cache = _empty_cache()
        cache.update(legacy)
        for key, default in (("lists", []), ("rules", []), ("mapping", {})):
            cache.setdefault(key, default)
        cache.setdefault("domain_hashes", {})
        cache.setdefault("reverse_mappings", {})
        for entry in cache["domain_hashes"].values():
            entry.setdefault("phase", "done")
        cache["__legacy__"] = True
        return cache

    return _empty_cache()


def load_cache() -> Cache:
    """Load the cache, trusting it only after a successful workflow run."""
    if is_running_in_github_actions():
        status, completed_run_ids = get_latest_workflow_status()
        delete_completed_workflows(completed_run_ids)
        if status == "success":
            return _read_cache()
        return _empty_cache()
    return _read_cache()


def save_cache(cache: Cache, changed_list: Optional[str] = None) -> None:
    """Commit the cache to disk.

    ``changed_list`` names the Cloudflare list whose items were just changed;
    only that list file is rewritten. Metadata-only commits (rules, sync
    phase) just rewrite the small index. The first save after loading a legacy
    cache writes every file once.
    """
    previous_index = _read_index()
    migrate_all = bool(cache.pop("__legacy__", False)) or previous_index is None
    dirty_desired = set(cache.pop("__dirty_desired__", set()))

    for directory in (CACHE_DIR, CACHE_LISTS_DIR, CACHE_DESIRED_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    # Desired domain sets change once per sync, not once per list mutation.
    desired = cache.get("domain_hashes", {})
    if migrate_all:
        dirty_desired.update(desired)
    for prefix in dirty_desired:
        entry = desired.get(prefix)
        if entry is not None:
            _atomic_write_json(_desired_path(prefix), sorted(entry.get("domains", [])))

    mapping = cache.get("mapping", {})
    if migrate_all:
        to_write = set(mapping)
    elif changed_list is not None:
        to_write = {changed_list}
    else:
        to_write = set()

    list_hashes: dict[str, str] = {}
    for list_id in to_write:
        domains = mapping.get(list_id)
        if domains is None:
            _remove_file(_list_path(list_id))
            continue
        domains = list(domains)
        _atomic_write_json(_list_path(list_id), domains)
        list_hashes[list_id] = _hash_domains(domains)

    # Carry over hashes of untouched lists; stale ones disappear with this
    # rebuild, so deleted list files are never resurrected on load.
    previous_hashes = (previous_index or {}).get("list_hashes") or {}
    for list_id, digest in previous_hashes.items():
        if list_id in mapping and list_id not in list_hashes:
            list_hashes[list_id] = digest

    index = {
        "version": 2,
        "lists": cache.get("lists", []),
        "rules": cache.get("rules", []),
        "list_hashes": list_hashes,
        "domain_hashes": {
            prefix: {
                "hash": entry.get("hash"),
                "phase": entry.get("phase", "done"),
            }
            for prefix, entry in desired.items()
        },
    }
    _atomic_write_json(CACHE_INDEX_FILE, index)


def get_current_lists(cache: Cache, list_name: str) -> list[dict]:
    """Return cached lists matching ``list_name`` (fetching on cache miss)."""
    cached = [lst for lst in cache["lists"] if lst["name"].startswith(list_name)]
    if cached:
        return cached

    current_lists = get_lists(list_name)
    existing_ids = {lst["id"] for lst in cache["lists"]}
    for lst in current_lists:
        if lst["id"] not in existing_ids:
            cache["lists"].append(lst)
    save_cache(cache)
    return current_lists


def get_current_rules(cache: Cache, rule_name: str) -> list[dict]:
    """Return cached rules matching ``rule_name`` (fetching on cache miss)."""
    cached = [rule for rule in cache["rules"] if rule["name"].startswith(rule_name)]
    if cached:
        return cached

    current_rules = get_rules(rule_name)
    existing_ids = {rule["id"] for rule in cache["rules"]}
    for rule in current_rules:
        if rule["id"] not in existing_ids:
            cache["rules"].append(rule)
    save_cache(cache)
    return current_rules


def get_list_items_cached(cache: Cache, list_id: str) -> list[str]:
    if list_id in cache["mapping"]:
        return cache["mapping"][list_id]
    items = get_list_items(list_id)
    cache["mapping"][list_id] = items
    save_cache(cache, changed_list=list_id)
    return items


def compute_domain_hash(domains) -> str:
    """Deterministic hash of a domain collection, used to skip no-op syncs."""
    return hashlib.sha256("\n".join(sorted(domains)).encode()).hexdigest()


def is_sync_complete(cache: Cache, prefix: str) -> bool:
    """Whether the last recorded sync finished (including its rule update)."""
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    return bool(entry) and entry.get("phase", "done") == "done"


def get_cached_domain_state(cache: Cache, prefix: str) -> tuple[Optional[str], set[str]]:
    """Return ``(hash, cached_domain_set)`` for a list prefix.

    While a sync is unfinished (``phase != 'done'``), the diff base is the
    domain set actually stored on Cloudflare. This lets an interrupted run
    finish the remaining list/rule work instead of being skipped by the hash
    fast path.
    """
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    if entry is None:
        return None, set()
    if entry.get("phase", "done") != "done":
        return entry.get("hash"), _prefix_domains(cache, prefix)
    return entry.get("hash"), set(entry.get("domains", []))


def set_cached_domain_state(cache: Cache, prefix: str, domains) -> None:
    """Record the desired domain set and mark the sync as in progress."""
    ordered = sorted(domains)
    cache.setdefault("domain_hashes", {})[prefix] = {
        "hash": compute_domain_hash(ordered),
        "domains": ordered,
        "phase": "lists",
    }
    cache.setdefault("__dirty_desired__", set()).add(prefix)


def set_sync_phase(cache: Cache, prefix: str, phase: str) -> None:
    """Mark a prefix as fully reconciled (only then is the fast path valid)."""
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    if entry is not None:
        entry["phase"] = phase


def get_domain_diff(new_domains, cached_domains: set[str]) -> tuple[set[str], set[str]]:
    """Compute the exact add/remove sets between new and cached domains."""
    new_set = set(new_domains)
    return new_set - cached_domains, cached_domains - new_set


def get_cached_reverse_mapping(cache: Cache, prefix: str) -> dict[str, str]:
    """Return the ``{domain: list_id}`` reverse mapping for a prefix."""
    return cache.get("reverse_mappings", {}).get(prefix, {})


def set_cached_reverse_mapping(
    cache: Cache, prefix: str, mapping: dict[str, str]
) -> None:
    cache.setdefault("reverse_mappings", {})[prefix] = mapping


def build_reverse_mapping(
    cache: Cache, list_ids: list[str], prefix: str
) -> dict[str, str]:
    """Build ``{domain: list_id}`` from the cached forward mapping."""
    reverse: dict[str, str] = {}
    mapping = cache.get("mapping", {})
    prefix_lists = {
        lst["id"] for lst in cache.get("lists", []) if lst["name"].startswith(prefix)
    }
    for list_id in list_ids:
        if list_id in prefix_lists and list_id in mapping:
            for domain in mapping[list_id]:
                reverse[domain] = list_id
    return reverse


def extract_list_ids(rule: dict | None) -> set[str]:
    if not rule or not rule.get("traffic"):
        return set()
    return set(IDS_PATTERN.findall(rule["traffic"]))


def is_running_in_github_actions() -> bool:
    return os.getenv("GITHUB_ACTIONS") == "true"


def delete_completed_workflows(completed_run_ids: list[int]) -> None:
    for run_id in completed_run_ids:
        GithubAPI.delete(f"/repos/{GITHUB_REPOSITORY}/actions/runs/{run_id}")


def get_latest_workflow_status() -> tuple[str | None, list[int]]:
    runs_url = f"/repos/{GITHUB_REPOSITORY}/actions/runs?per_page=5"
    runs = GithubAPI.get(runs_url).get("workflow_runs", [])
    completed_runs = [run for run in runs if run["status"] == "completed"]

    if completed_runs:
        latest_run = completed_runs[0]
        completed_run_ids = [run["id"] for run in completed_runs]
        return latest_run["conclusion"], completed_run_ids

    return None, []


def delete_cache() -> None:
    caches_url = f"/repos/{GITHUB_REPOSITORY}/actions/caches"
    caches = GithubAPI.get(caches_url).get("actions_caches", [])
    for cache_id in [cache["id"] for cache in caches]:
        GithubAPI.delete(f"{caches_url}/{cache_id}")
