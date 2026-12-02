# Roadmap

Ordered by what blocks a real user today. Nothing here is speculative scope —
each item maps to a request that shows up in bug-bounty and red-team workflows.

## 0.1 — shipped

- HAR, JSON, XML (Burp), text, log formats
- Deterministic `<REDACTED:kind:hash>` placeholders with optional salt
- Fingerprint map output for cross-referencing within a report
- 19 unit tests, CI on Python 3.10–3.13

## 0.2 — pre-commit and batch

- `proofscrub --check` mode: exit non-zero when unredacted secrets are present,
  for use as a git pre-commit hook on `evidence/` directories.
- Directory and glob input (`proofscrub evidence/ --out-dir out/`) with a
  per-file summary and a single combined map.
- `--fail-on kind` to make specific leaks blocking in CI.

## 0.3 — wider capture formats

- ZAP session files
- `mitmproxy` flow exports
- Postman collections and environments
- WARC records (truncated text payloads only)

## 0.4 — rules people actually need

- Configurable rule files so teams can add internal token formats without
  forking (`rules.toml`, loaded with `--rules`).
- Allow-lists for values that look sensitive but are not (public test keys,
  example tokens in documentation).
- Entropy-based detection for high-entropy strings next to credential-ish keys,
  opt-in because it is the noisiest rule in the box.

## 0.5 — report integration

- `--template h1|bugcrowd|intigriti` output that pairs the scrub summary with a
  manifest of what was removed, so a triager can see the redaction was real.
- JSON manifest suitable for attaching to a disclosure record.

## Explicit non-goals

- Screenshots and images. OCR-based redaction is a different tool with a
  different failure mode; recommending a manual pass is more honest.
- Network fetches of any kind. The tool stays offline.
- "Guaranteed safe" claims. Coverage is documented; the user still reads the
  output before sending it.
