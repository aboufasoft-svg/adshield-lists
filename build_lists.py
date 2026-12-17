#!/usr/bin/env python3
"""
AdShield Lists Factory (Phase 1)
- Fetches raw ad-blocking & adult-blocking lists
- Normalizes & validates domains (matching Java HostsParser rules)
- Enforces protected_allowlist.txt (including all parent domains)
- Enforces Sanity Gate (minimum count + max 25% drop vs previous manifest)
- Generates ads.txt.gz, adult.txt.gz, adult_seed.bin (ADS1 signed int64), lists.json
"""

import argparse
import base64
import datetime
import gzip
import hashlib
import json
import os
import re
import subprocess
import struct
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Iterable, List, Optional, Set

ADS_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "https://adaway.org/hosts.txt",
]

ADULT_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/nsfw.txt",
]

ADS1_MAGIC = 0x41445331  # "ADS1"
DEFAULT_SEED_LIMIT = 100_000
EXPECTED_SIGNING_PUBLIC_KEY_DER_B64 = (
EXPECTED_SIGNING_PUBLIC_KEY_DER_B64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEq0VHQDnJa8Qqten85yaXVZa0ba1Fb/NngnY/O5WZ5A2Ni8cSfTsSjU6cUSgL1tHEOGLP0aqSEwPrQ6wBTEBAcw=="
)    LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

IGNORED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "0.0.0.0",
}


def domain_hash_signed64(domain: str) -> int:
    """
    Exact match for Java DomainSet.hash(String):
    64-bit FNV-1a + Murmur3 finalizer, returned as signed 64-bit int (-2^63 .. 2^63-1)
    so Python sorting matches Java Arrays.sort(long[]).
    """
    h = 0xCBF29CE484222325
    for ch in domain:
        h ^= ord(ch) & 0xFF
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    if h >= 0x8000000000000000:
        h -= 0x10000000000000000
    return h


def is_valid_domain(host: str) -> bool:
    if not host or len(host) > 253 or "." not in host:
        return False
    if host in IGNORED_HOSTS or IPV4_RE.match(host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for lbl in labels:
        if not LABEL_RE.match(lbl):
            return False
    if labels[-1].isdigit():
        return False
    return True


def parse_lines(lines: Iterable[str], out: Set[str]) -> None:
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!") or line.startswith("["):
            continue
        # Strip inline comments
        hash_idx = line.find("#")
        if hash_idx >= 0:
            line = line[:hash_idx].strip()
        if not line:
            continue

        # AdGuard format: ||example.com^ or ||example.com^$important
        if line.startswith("||"):
            rest = line[2:]
            caret = rest.find("^")
            if caret < 0:
                continue
            cand = rest[:caret].strip().lower().rstrip(".")
            if is_valid_domain(cand):
                out.add(cand)
            continue

        if line.startswith("@@"):
            continue

        parts = line.split()
        if len(parts) == 1:
            cand = parts[0].lower().rstrip(".")
            if is_valid_domain(cand):
                out.add(cand)
        else:
            # Hosts format: 0.0.0.0 domain1 domain2 ...
            first = parts[0]
            if first in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                for p in parts[1:]:
                    cand = p.lower().rstrip(".")
                    if is_valid_domain(cand):
                        out.add(cand)


def load_protected_forbidden(path: Path) -> Set[str]:
    """
    Returns the set of protected domains AND all of their parent domains,
    so neither a protected domain nor any parent of it can ever be blocked.
    """
    forbidden: Set[str] = set()
    if not path.exists():
        return forbidden
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower().rstrip(".")
        if not line:
            continue
        parts = line.split(".")
        for i in range(len(parts)):
            parent = ".".join(parts[i:])
            if parent:
                forbidden.add(parent)
    return forbidden


def filter_domains(domains: Set[str], forbidden: Set[str]) -> List[str]:
    cleaned = [d for d in domains if d not in forbidden]
    cleaned.sort()
    return cleaned


def fetch_url(url: str, timeout: int = 30) -> List[str]:
    import urllib.parse
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"Only HTTPS URLs are permitted: {url}")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "AdShield-ListsFactory/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        raw = resp.read()
    return raw.decode("utf-8", errors="replace").splitlines()


def write_gzip_list(path: Path, domains: List[str]) -> tuple[int, str]:
    payload = ("\n".join(domains) + "\n").encode("utf-8")
    with open(path, "wb") as f:
        with gzip.GzipFile(fileobj=f, mode="wb", compresslevel=9, mtime=0) as gz:
            gz.write(payload)
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def write_domain_set_bin(path: Path, domains: List[str], limit: int) -> tuple[int, int, str]:
    subset = domains[:limit] if limit > 0 else domains
    hashes = sorted(domain_hash_signed64(d) for d in subset)
    # Deduplicate any theoretical 64-bit collision
    unique_hashes: List[int] = []
    prev = None
    for h in hashes:
        if h != prev:
            unique_hashes.append(h)
            prev = h
    header = struct.pack(">II", ADS1_MAGIC, len(unique_hashes))
    body = struct.pack(f">{len(unique_hashes)}q", *unique_hashes) if unique_hashes else b""
    blob = header + body
    path.write_bytes(blob)
    return len(unique_hashes), len(blob), hashlib.sha256(blob).hexdigest()


def sanity_check(name: str, count: int, min_count: int, prev_manifest: Optional[dict]) -> None:
    if count < min_count:
        raise RuntimeError(
            f"[Sanity Gate FAILED] '{name}' has {count} domains, below minimum {min_count}."
        )
    if prev_manifest and name in prev_manifest:
        prev_count = int(prev_manifest[name].get("count", 0))
        if prev_count > 0 and count < prev_count * 0.75:
            raise RuntimeError(
                f"[Sanity Gate FAILED] '{name}' dropped by >25%: {prev_count} -> {count}."
            )


def sign_manifest(manifest_path: Path, private_key_path: Path) -> None:
    """Write a detached Base64 ECDSA/SHA-256 signature after verifying it with OpenSSL."""
    if not private_key_path.is_file():
        raise RuntimeError(f"Signing key not found: {private_key_path}")
    signature_path = manifest_path.with_name(manifest_path.name + ".sig")
    with tempfile.TemporaryDirectory(prefix="adshield-lists-sign-") as tmp:
        tmp_dir = Path(tmp)
        signature_der = tmp_dir / "lists.json.sig.der"
        public_key = tmp_dir / "public.pem"
        public_key_der = tmp_dir / "public.der"
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(private_key_path),
             "-out", str(signature_der), str(manifest_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key_path), "-pubout",
             "-out", str(public_key)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key_path), "-pubout", "-outform", "DER",
             "-out", str(public_key_der)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if base64.b64encode(public_key_der.read_bytes()).decode("ascii") != EXPECTED_SIGNING_PUBLIC_KEY_DER_B64:
            raise RuntimeError("Signing key does not match the public key pinned in the Android app.")
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key),
             "-signature", str(signature_der), str(manifest_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        encoded = base64.b64encode(signature_der.read_bytes()).decode("ascii")
    signature_path.write_text(encoded + "\n", encoding="ascii")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify AdShield blocklists")
    ap.add_argument("--out", default="dist", help="Output directory")
    ap.add_argument("--prev-manifest", default="", help="Optional previous lists.json for drop check")
    ap.add_argument("--min-ads", type=int, default=50000)
    ap.add_argument("--min-adult", type=int, default=50000)
    ap.add_argument("--seed-limit", type=int, default=DEFAULT_SEED_LIMIT)
    ap.add_argument("--signing-key", default=os.environ.get("ADSHIELD_LISTS_SIGNING_KEY", ""),
                    help="PEM P-256 signing key; writes detached lists.json.sig")
    ap.add_argument("--local-ads", nargs="*", default=[], help="Local ads files instead of network")
    ap.add_argument("--local-adult", nargs="*", default=[], help="Local adult files instead of network")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    forbidden = load_protected_forbidden(here / "protected_allowlist.txt")

    prev_manifest = None
    if args.prev_manifest and Path(args.prev_manifest).exists():
        try:
            prev_manifest = json.loads(Path(args.prev_manifest).read_text(encoding="utf-8"))
        except Exception:
            prev_manifest = None

    # 1. Gather Ads
    ads_raw: Set[str] = set()
    if args.local_ads:
        for p in args.local_ads:
            parse_lines(Path(p).read_text(encoding="utf-8").splitlines(), ads_raw)
    else:
        for url in ADS_SOURCES:
            try:
                lines = fetch_url(url)
                parse_lines(lines, ads_raw)
                print(f"[ads] fetched {url} -> total {len(ads_raw)}")
            except Exception as e:
                print(f"[ads] warning: failed {url}: {e}", file=sys.stderr)

    custom_ads = here / "custom_ads.txt"
    if custom_ads.exists():
        parse_lines(custom_ads.read_text(encoding="utf-8").splitlines(), ads_raw)

    ads_list = filter_domains(ads_raw, forbidden)
    sanity_check("ads", len(ads_list), args.min_ads, prev_manifest)

    # 2. Gather Adult
    adult_raw: Set[str] = set()
    if args.local_adult:
        for p in args.local_adult:
            parse_lines(Path(p).read_text(encoding="utf-8").splitlines(), adult_raw)
    else:
        for url in ADULT_SOURCES:
            try:
                lines = fetch_url(url)
                parse_lines(lines, adult_raw)
                print(f"[adult] fetched {url} -> total {len(adult_raw)}")
            except Exception as e:
                print(f"[adult] warning: failed {url}: {e}", file=sys.stderr)

    custom_adult = here / "custom_adult.txt"
    if custom_adult.exists():
        parse_lines(custom_adult.read_text(encoding="utf-8").splitlines(), adult_raw)

    adult_list = filter_domains(adult_raw, forbidden)
    sanity_check("adult", len(adult_list), args.min_adult, prev_manifest)

    # 3. Write outputs
    ads_size, ads_sha = write_gzip_list(out_dir / "ads.txt.gz", ads_list)
    adult_size, adult_sha = write_gzip_list(out_dir / "adult.txt.gz", adult_list)
    seed_count, seed_size, seed_sha = write_domain_set_bin(
        out_dir / "adult_seed.bin", adult_list, args.seed_limit
    )

    manifest = {
        "version": 1,
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ads": {
            "file": "ads.txt.gz",
            "count": len(ads_list),
            "size": ads_size,
            "sha256": ads_sha,
        },
        "adult": {
            "file": "adult.txt.gz",
            "count": len(adult_list),
            "size": adult_size,
            "sha256": adult_sha,
        },
        "adultSeed": {
            "file": "adult_seed.bin",
            "count": seed_count,
            "size": seed_size,
            "sha256": seed_sha,
        },
    }
    manifest_path = out_dir / "lists.json"
    signature_path = out_dir / "lists.json.sig"
    if signature_path.exists():
        signature_path.unlink()
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    if args.signing_key:
        sign_manifest(manifest_path, Path(args.signing_key))

    root_version = here.parent / "version.json"
    if root_version.exists():
        (out_dir / "version.json").write_text(root_version.read_text(encoding="utf-8"), encoding="utf-8")

    signature_state = "signed" if args.signing_key else "unsigned development build (not publishable)"
    print(f"SUCCESS: {signature_state}; ads={len(ads_list)} ({ads_size} B), adult={len(adult_list)} ({adult_size} B), seed={seed_count} ({seed_size} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
