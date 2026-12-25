# Changelog

## Unreleased

- Fixed: an `argument_values` entry written as a string (`{"path": "/home/john/notes.txt"}`) was a substring test, so `/` or `john` were allowed. Entries must now be lists and are compared exactly (`true` is not `1`); anything else is unusable input.
- Fixed: structured call results (`{"content": [...]}`) were turned into a Python repr, so hidden characters were never seen. Every string inside is now scanned and `redacted_result` keeps the JSON shape.
- `SUSPICIOUS` covers more real poisoning shapes: cross-tool shadowing, environment-variable secrets passed through a parameter, dotfile and credential paths, concealment from the user, BCC or redirected mail and `<SYSTEM>` tags. The tests hold a poisoning corpus and a benign corpus.
- `HIDDEN_TEXT` covers bidi isolates (U+2066 to U+2069), soft hyphen, Arabic letter mark, Mongolian vowel separator, Hangul fillers and every other format character, and tool names are checked too.
- `scan` coverage counts a tool with no baseline entry as undecided.
- Redaction catches Bearer, Paystack/Stripe and Flutterwave keys, no longer takes quadratic time on long dotted text, and a result that already holds a placeholder such as `[EMAIL_001]` no longer stops the scan.

- `scan` and `access` reports have a `coverage` block, a one-line summary on stderr and in the HTML report. `scan` notes what pattern matching cannot see and whether a baseline was supplied; `access` counts unknown actions as undecided.
- `--min-coverage PCT`: exit 3 when fewer than PCT percent of items were decided and nothing else failed.
- `HIDDEN_TEXT` no longer fires on a zero-width joiner or non-joiner that sits between two letters of the same joining script (Persian and other Arabic-script text, Indic scripts, Thai, Khmer, Myanmar) or inside an emoji sequence. Joiners next to Latin text, at the edges of a string, and every other invisible character are still reported.
- `scan` accepts `approved_definitions`; a `CHANGED` finding then lists what changed (`added`, `removed`, `extended` with the appended text, `edited` with before and after). Status and strict-mode behaviour are unchanged.

## 0.1.0

First release.

- `scan`: fingerprint tool definitions, compare with an approved baseline, flag instruction-shaped or hidden text in descriptions and schemas, and decide ALLOW or BLOCK for recorded calls against an explicit policy.
- `baseline`: write the approved fingerprints for a tool list.
- `access`: turn a declared permission inventory into plain-language capabilities and flag broad or high-impact ones.
