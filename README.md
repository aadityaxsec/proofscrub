# proofscrub

[![ci](https://github.com/aadityaxsec/proofscrub/actions/workflows/ci.yml/badge.svg)](https://github.com/aadityaxsec/proofscrub/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/aadityaxsec/proofscrub)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Redact secrets and PII from security evidence before you attach it to a report.

Bug bounty and red-team work produces raw evidence: HAR exports, Burp XML, JSON
API dumps, terminal logs, screenshots-adjacent text. That evidence is full of
live session cookies, bearer tokens, JWTs, API keys, private keys, customer
emails. Every platform's disclosure rules say the same thing — don't upload
someone else's credentials. Almost every report still does, because scrubbing
by hand is slow and easy to get wrong.

`proofscrub` is a single-file-at-a-time scrubber with no network access and no
dependencies outside the Python standard library. It replaces every match with a
**deterministic fingerprint**, so the same secret keeps the same placeholder
across a whole report without the secret itself being recoverable.

```
Cookie: session=8f14e45fceea → Cookie: <REDACTED:header:6b86b273ff34>
```

Two occurrences of the same value get the same fingerprint. Two different
values never do. You can still write "the cookie used in request 3 is the same
one leaked in response 9" without publishing the cookie.

## Install

```bash
pip install proofscrub          # from PyPI, once released
pipx install proofscrub         # recommended for CLI use
pip install -e .                # from a clone
```

Requires Python 3.10+. Nothing else.

## Usage

```bash
# One file, output to a new path
proofscrub capture.har -o capture.clean.har

# Try it with the synthetic capture in examples/
proofscrub examples/sample.har -o /tmp/clean.har

# Format guessed from suffix; override it when it isn't
proofscrub evidence.bin --format xml -o evidence.clean.xml

# Read stdin, write stdout
cat burp-export.xml | proofscrub - --format xml > clean.xml

# Keep a fingerprint map for cross-referencing
proofscrub capture.har -o clean.har --map fingerprints.json

# Salt the hashes so fingerprints can't be dictionary-matched against known values
proofscrub capture.har -o clean.har --salt "$(openssl rand -hex 16)"
```

Exit codes: `0` success, `2` input or usage error. A summary line goes to
stderr, the scrubbed document goes to stdout or `-o`.

### Formats

| Format | Detected by | What gets walked |
| --- | --- | --- |
| `har`  | `.har`  | Requests/responses, headers by name, cookies, query strings, bodies |
| `json` | `.json` | Every key, recursively; sensitive keys redacted whole |
| `xml`  | `.xml`  | Burp-style `<name>/<value>` pairs plus pattern sweep |
| `text` | `.txt`  | Pattern sweep over raw text |
| `log`  | `.log`  | Pattern sweep over raw text |

`--format auto` is the default and uses the suffix; unknown suffixes fall back
to `text`.

### What gets caught

Pattern-based, matching the shapes that actually appear in evidence:

- Private key blocks (RSA, EC, OpenSSH, DSA)
- JWTs (`eyJ…` three-part tokens)
- `Authorization: Bearer …` and other auth headers
- `Cookie` / `Set-Cookie` header values
- GitHub, AWS, Slack, Stripe key prefixes
- `api_key=`, `access_token=`, `password=`, `client_secret=` style assignments
- Email addresses
- Burp XML `<name>Cookie</name><value>…</value>` pairs
- HAR header objects where `name` is sensitive, regardless of the key `value`

Key-based, for JSON and HAR structures: `authorization`, `cookie`, `set-cookie`,
`csrf`, `password`, `secret`, `api_key`, `access_token`, `refresh_token`,
`id_token`, `session`, `jwt`, `private_key`, `email`, `phone`, and friends.
Keys are normalized before comparison, so `X-CSRF-Token`, `x_csrf_token` and
`xcsrftoken` all hit the same rule.

## The fingerprint

```
<REDACTED:kind:12-hex-chars>
```

`kind` is the rule that fired (`header`, `credential`, `jwt`, `email`, `field`,
`burp_field`, …), and the hash is `sha256(salt + value)[:12]`.

- Same value → same fingerprint, everywhere in the file.
- Different value → different fingerprint.
- With `--salt`, fingerprints are unguessable without the salt. Without it, a
  known secret can be confirmed by hashing a guess — fine for internal
  cross-referencing, not fine for a public report.
- The map file records the fingerprint-to-count relationship only. It never
  contains the original value, so it is safe to keep alongside the report.

## Evidence workflow

1. Capture as usual.
2. Scrub before anything leaves the machine:
   ```bash
   proofscrub evidence.har -o /tmp/clean.har --map /tmp/map.json --salt "$SALT"
   ```
3. `grep -iE 'eyJ|ghp_|AKIA|BEGIN .*PRIVATE' /tmp/clean.har` — should be empty.
4. Attach `/tmp/clean.har`, not the original.
5. Keep `map.json` privately if you need to correlate across files.

`proofscrub` is a scrubber, not a guarantee. It catches known shapes. Custom
internal token formats, unusual encodings, secrets embedded in binary blobs, and
anything inside an image are out of scope — read the output before you send it.

## Library use

```python
from proofscrub import Redactor

result = Redactor(salt="per-report").redact(open("capture.har").read(), "har")
print(result.summary())          # "field=3, header=7"
open("clean.har", "w").write(result.text)
print(result.fingerprints)       # {"<REDACTED:header:abc123def456>": "abc123def456"}
```

`Redactor` is reusable; call `.reset()` or construct a new one per document.
`redact()` raises `ValueError` on malformed JSON or an unsupported format, so a
caller can decide whether to abort or fall back.

## Design notes

- **Standard library only.** Evidence scrubbing happens on machines with no
  package access and no tolerance for a compromised dependency.
- **No network calls.** Nothing is uploaded, ever. Audit the source; it is
  small enough to read in one sitting.
- **Deterministic.** The same input and salt produce the same output, byte for
  byte. Good for diffs and for proving a report wasn't re-edited.
- **Fail closed.** Malformed JSON is an error, not a best-effort pass.
- **No false sense of safety.** Rules are visible and testable; absent coverage
  is documented rather than hidden behind a "sensitive data" checkbox.

## Contributing

```bash
git clone https://github.com/aadityaxsec/proofscrub
cd proofscrub
python -m unittest discover -s tests -v
```

New rules are one `Pattern` entry plus a test that fails on the raw value and
passes on the placeholder. Keep patterns anchored where possible; a rule that
over-matches eats report text and makes the tool useless.

Issues with a real evidence sample (scrubbed, obviously) are the most useful
kind.

## License

MIT. See [LICENSE](LICENSE).
