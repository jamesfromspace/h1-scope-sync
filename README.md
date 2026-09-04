# HackerOne Scope Sync

Pull bounty-eligible, submission-eligible structured scopes from HackerOne and keep one plain-text file per asset type.

Each file contains only asset identifiers, one per line.

Example:

```text
h1-results/
├── wildcard.txt
├── url.txt
├── cidr.txt
└── source_code.txt
```

`h1-results/wildcard.txt`:

```text
*.example.com
*.example.net
*.target.tld
```

## Requirements

- Python 3.10+
- HackerOne API credentials
- `requests`

## Local setup

```bash
python -m pip install -r requirements.txt

export H1_USERNAME="your_api_username"
export H1_TOKEN="your_api_token"

python h1_scopes.py --types all --output-dir h1-results --prune
```

Interactive selection is also supported:

```bash
python h1_scopes.py
```

Or select specific types:

```bash
python h1_scopes.py --types URL,WILDCARD,CIDR
```

## GitHub Actions

The included workflow runs daily and can also be launched manually from the Actions tab.

Add these repository secrets:

- `H1_USERNAME`
- `H1_TOKEN`

Path:

```text
Repository
→ Settings
→ Secrets and variables
→ Actions
→ New repository secret
```

The workflow regenerates the result files and commits only when the scope actually changes.

## Output behavior

- Only programs offering bounties are included.
- Only programs currently accepting submissions are included.
- Only structured scopes with both `eligible_for_submission` and `eligible_for_bounty` enabled are included.
- Identifiers beginning with `*.` are normalized into `wildcard.txt`.
- Assets are deduplicated and sorted.
- `--prune` removes stale generated `.txt` files so the directory represents the current result set.

## Security

Do not commit HackerOne API credentials. Keep them in GitHub Actions secrets or local environment variables.

Consider keeping the repository private if the aggregated dataset contains information you do not intend to republish.
