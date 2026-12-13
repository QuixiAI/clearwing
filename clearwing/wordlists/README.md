# Clearwing Bundled Wordlists

This directory ships compact, license-clean, in-house micro-wordlists (MIT, authored for Clearwing) so offline discovery and fuzzing work out of the box without network access or third-party licensing ambiguity.

## Bundled Lists

| Name | File | Purpose |
| --- | --- | --- |
| `common` | `common.txt` | High-signal web paths, metadata endpoints, admin panels, and well-known files |
| `api` | `api.txt` | Common REST, GraphQL, RPC, and SCIM API endpoints |
| `subdomains` | `subdomains.txt` | High-signal infrastructure, environment, and service subdomains |
| `params` | `params.txt` | Common query/body parameter names for discovery and fuzzing |

## Python API

```python
from clearwing.wordlists import get_wordlist_path, load_wordlist

path = get_wordlist_path("common")
entries = load_wordlist("api")
```

## Fetching Larger Tiers

To fetch larger curated tiers with mandatory pinned SHA-256 verification and case-sensitive deduplication, run:

```bash
python scripts/fetch_wordlists.py --tier small --output-dir ~/.clearwing/wordlists
```

Supported tiers: `small`, `medium`, `full`. Every upstream URL must carry a pinned SHA-256 digest; unpinned URLs are refused.
