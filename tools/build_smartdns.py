#!/usr/bin/env python3
"""Convert upstream ACL4SSR ChinaDomain rules to a SmartDNS domain-set."""

import argparse
import collections
import pathlib
import re
import urllib.request

SOURCE = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list"
IGNORED = {"DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")


def normalize_domain(value):
    domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(domain) > 253 or not all(LABEL.fullmatch(part) for part in domain.split(".")):
        raise ValueError(f"Invalid domain: {value!r}")
    return domain


def convert(text):
    suffixes, exact = set(), set()
    counts = collections.Counter()
    for number, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [part.strip() for part in line.split(",")]
        kind = fields[0]
        if kind in IGNORED:
            counts[kind] += 1
            continue
        if kind not in {"DOMAIN", "DOMAIN-SUFFIX"} or len(fields) != 2:
            raise ValueError(f"Unsupported rule on line {number}: {line!r}")
        domain = normalize_domain(fields[1])
        if kind == "DOMAIN-SUFFIX":
            suffixes.add(domain)
        else:
            exact.add(domain)
    # A grossly incomplete download must not replace the published list.
    if not 100 <= len(suffixes) + len(exact) <= 5000:
        raise ValueError("Unexpected rule count; inspect upstream before publishing")
    rules = sorted(suffixes | {"-." + domain for domain in exact})
    result = (
        "# SmartDNS domain-set derived from ACL4SSR/ACL4SSR Clash/ChinaDomain.list\n"
        "# Plain domain: domain and subdomains; -.domain: exact domain only.\n"
        "# All domain rules, including TLD suffixes, are retained; keyword/IP rules excluded.\n"
        + "\n".join(rules)
        + "\n"
    )
    counts.update(suffix=len(suffixes), exact=len(exact), output=len(rules))
    return result, counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, default=pathlib.Path("SmartDNS/ChinaDomain.list"))
    args = parser.parse_args()
    if args.input:
        text = args.input.read_text(encoding="utf-8")
    else:
        request = urllib.request.Request(SOURCE, headers={"User-Agent": "ACL4SSR-SmartDNS-converter"})
        with urllib.request.urlopen(request, timeout=30) as response:
            content = response.read(1_000_001)
        if len(content) > 1_000_000:
            raise ValueError("Unexpected source size")
        text = content.decode("utf-8")
    output, counts = convert(text)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Validate before writing. Git records previous published versions.
    args.output.write_text(output, encoding="utf-8")
    print(dict(counts))
    print(f"Output: {args.output}, {len(output.encode('utf-8'))} bytes")


if __name__ == "__main__":
    main()
