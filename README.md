# SecretHunter

SecretHunter is a small command line tool that scans a folder for secrets you probably didn't mean to commit, like API keys and hardcoded passwords. It's a single Python file with no dependencies, and it prints a score at the end so you can see at a glance how bad (or good) things look.

<img width="752" height="662" alt="Screenshot 2026-12-04 185007" src="https://github.com/user-attachments/assets/0f1918b2-1604-449d-be02-d7753f681471" />

I built it because I wanted a quick way to sanity check a project before pushing it to GitHub, without setting up a full-blown security tool.

## What it looks for

| Type | What it matches |
|------|-----------------|
| Stripe live key | anything starting with `sk_live_` |
| OpenAI key | `sk-` followed by 20 or more letters, numbers, dashes or underscores (so newer `sk-proj-` keys are caught too) |
| Hardcoded password | a `password` variable assigned a quoted string with `=` or `:`, in any capitalization |
| Supabase service role key | the standard HS256 JWT header, which starts with `eyJhbGciOiJIUzI1NiIs` |
| AWS access key ID | `AKIA` or `ASIA` followed by 16 uppercase letters or digits |
| GitHub token | classic tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained `github_pat_` tokens |
| Private key header | the start line of an RSA, EC, DSA, OpenSSH or PGP private key block |

One thing to know about the Supabase check: that header is shared by every HS256 JWT, so it will also flag other tokens, including Supabase anon keys. Treat it as "worth a look", not as proof.

## What it skips

- Folders: `.git`, `node_modules`, `venv`, `__pycache__`, `dist`, `build`
- File types: `.png`, `.jpg`, `.jpeg`, `.gif`, `.pdf`, `.zip`, `.mp4`, `.ico`
- Any file that looks binary (it checks for null bytes)
- Files it isn't allowed to read. It just moves on instead of crashing.
- Itself, so it doesn't flag its own patterns

## Getting started

You only need Python 3.6 or newer.

```bash
git clone https://github.com/m2s6h03/secret-hunter.git
cd secret-hunter
python secret_scanner.py
```

On macOS and Linux you might need to type `python3` instead of `python`.

## Usage

```bash
# scan the folder you're in
python secret_scanner.py

# scan a specific folder
python secret_scanner.py ./my-project

# scan with an absolute path
python secret_scanner.py /home/you/projects/app

# show matches unredacted (default is masked)
python secret_scanner.py ./my-project --show-secrets
```

## Try it on the demo

The `test_project` folder has a `config.py` full of fake keys so you can see the tool in action:

```bash
python secret_scanner.py ./test_project
```

You should get 8 findings and a security score of 20/100. Each finding shows the file, the line number, what kind of secret it is, and the matching line (cut off at 60 characters so it doesn't wreck your terminal).

If you scan the whole repo instead, the demo file will get flagged too. That's expected, since it's literally there to be flagged.

## How the score works

You start at 100 and lose 10 points for every finding. It never goes below 0.

- 80 to 100: looking good
- 50 to 79: worth cleaning up
- under 50: go rotate some keys

## Using it in CI

The script exits with code `1` when it finds something and `0` when it doesn't, so you can use it in a pipeline or a pre-commit hook. Copy `secret_scanner.py` into your own project and add a workflow like this:

```yaml
name: Secret Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python secret_scanner.py .
```

## Good to know

- It's regex based, so you'll get the occasional false positive and it will miss secrets that don't fit these patterns.
- Matches are redacted in the output (only the first 4 characters of a secret are shown), so scan results are safer to share. Use `--show-secrets` if you want the full match, and be careful where you paste that.
- If you find a real key that's already been committed, rotate it. Deleting the line isn't enough because it's still sitting in your git history.
- For serious work, look at tools like [gitleaks](https://github.com/gitleaks/gitleaks) or [trufflehog](https://github.com/trufflesecurity/trufflehog). SecretHunter is meant to be a quick first pass, not a replacement.

## Ideas for later

- Custom patterns from a config file
- JSON output
- More key types (Google, Slack, database connection strings)
- An `--ignore` flag for extra paths

## License

MIT. See the [LICENSE](LICENSE) file.
