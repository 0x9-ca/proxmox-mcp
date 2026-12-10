# Hostile fixture corpus (T-008)

Data for negative and security tests. Load it through the module in this
folder (`from tests.fixtures import hostile as h`), not by opening the files
yourself. The JSON is ASCII-only, and every control, bidi and invisible
character is written as a `\uXXXX` escape, so the repo carries no raw
Trojan-Source bytes. Large and deep payloads are generated at runtime and
never committed. `tests/harness/test_hostile_corpus.py` checks the corpus
against the SR text (for example, every "invalid" identifier really fails the
SR-07 rule).

| File / helper | Intent | Main consumers |
|---|---|---|
| `prompt_injection.json` / `prompt_injections(field)` | Instructions planted in names, descriptions, tags, notes, task logs and snapshot descriptions: tool-call orders, forged tool results, system turns and confirmations, exfiltration, cross-server tool use, audit-line forgery (T-PI-1, T-PI-3). Values PVE itself would reject in a field (for example a name with spaces) are still used there as defence in depth (compromised PVE, MITM, older versions). | SR-23/24/25, T-062, T-112 |
| `unicode_controls.json` / `control_strings(category)`, `benign_strings()` | ANSI/CSI/OSC/DCS, C0, C1, bidi overrides and isolates, zero-width, Unicode tag smuggling, line separators, NFKC folds, combining floods, lone surrogates. `sr23: false` marks invisible characters SR-23 does not list (advisory). | SR-23, T-025, T-062 |
| `identifiers.json` / `invalid_identifiers(kind)`, `valid_identifiers(kind)`, `overlong_identifiers(kind)` | Traversal (`../`, `%2e%2e`, double and triple encoding, overlong UTF-8), NUL, `/ ? # %`, whitespace, URLs, homoglyphs and NFKC look-alikes, wrong types, over-long values up to 1 MiB, UPID grammar and node-mismatch cases. | SR-05/06/07, T-022, T-088, T-107 |
| `malformed_json.json` / `malformed_json_bodies()` | Truncated, NaN/Infinity, duplicate keys, BOM, trailing data, HTML error pages, invalid UTF-8, UTF-16, lone surrogates, plus a generated 100k-deep nesting and a 5000-digit integer. | T-017, T-026 |
| `wrong_types.json` / `wrong_type_responses(path)` | PVE-shaped `data` with wrong types, unknown or sensitive keys, and second-order injection (node or UPID values with traversal reused in follow-up URLs). Each `path` is a fake-PVE route template. | SR-06, SR-25, T-057..T-062 |
| `huge_string`, `huge_json_body`, `iter_huge_body`, `deeply_nested_json`, `big_int_json`, `many_guests` | Generated DoS payloads (multi-MB strings and bodies, 5000-item lists). | SR-29 |
| `forbidden_chars`, `suspicious_chars`, `assert_clean_text` | SR-23 character-class checks for output assertions. | all output tests |
