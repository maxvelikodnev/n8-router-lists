"""Build verified provider lists. No router configuration is required."""
import hashlib
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "release"


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def save(file, data):
    file.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def decode(file, domain):
    plain = file.with_suffix(".decoded.json")
    subprocess.run(["sing-box", "rule-set", "decompile", file, "-o", plain], check=True)
    networks, names = set(), set()
    for rule in json.loads(plain.read_text())["rules"]:
        if set(rule) - {"ip_cidr", "domain_suffix"}:
            raise ValueError(f"{file.name}: unexpected rule type")
        for key, entries in rule.items():
            for value in entries if isinstance(entries, list) else [entries]:
                if key == "domain_suffix":
                    if value != domain:
                        raise ValueError(f"{file.name}: unexpected domain")
                    names.add(value)
                else:
                    net = ipaddress.ip_network(value)
                    if not net.is_global or net.is_multicast or net.prefixlen < (8 if net.version == 4 else 16):
                        raise ValueError(f"{file.name}: unsafe prefix {net}")
                    networks.add(net)
    if not networks:
        raise ValueError(f"{file.name}: no networks")
    return networks, names


def collapse(items):
    return [str(net) for v in (4, 6) for net in ipaddress.collapse_addresses(
        n for n in items if n.version == v)]


def build(tmp):
    cfg = json.loads((ROOT / "upstreams.json").read_text())
    manifest = {}
    previous = OUT / "manifest.json"
    old = json.loads(previous.read_text()) if previous.exists() else {}
    recipe = digest(Path(__file__))
    for key, domain in cfg["services"].items():
        networks, names, sources = set(), set(), {}
        for source, pattern in cfg["sources"].items():
            url = pattern.format(id=key)
            f = tmp / f"{key}-{source}.srs"
            subprocess.run(["curl", "--proto", "=https", "-fsSL", "--retry", "3",
                            "--max-time", "45", "--max-filesize", "8388608", url, "-o", f], check=True)
            nets, domains = decode(f, domain)
            networks.update(nets)
            names.update(domains)
            sources[source] = dict(url=url, sha256=digest(f), networks=len(nets))
        if names != {domain}:
            raise ValueError(f"{key}: missing domain")
        prefixes = collapse(networks)
        src, dest = tmp / (key + ".json"), tmp / (key + ".srs")
        save(src, {"version": 2, "rules": [{"domain_suffix": sorted(names)}, {"ip_cidr": prefixes}]})
        prior = old.get(key, {})
        cached = OUT / dest.name
        if (prior.get("sources") == sources and prior.get("recipe") == recipe
                and prior.get("domain") == domain and cached.exists()
                and digest(cached) == prior.get("sha256")):
            shutil.copyfile(cached, dest)
            print(key, "unchanged")
        else:
            subprocess.run(["sing-box", "rule-set", "compile", src, "-o", dest], check=True)
        check, checked_names = decode(dest, domain)
        if collapse(check) != prefixes or checked_names != names:
            raise ValueError(f"{key}: failed round trip")
        manifest[key] = dict(recipe=recipe, sources=sources, networks=len(prefixes), domain=domain, sha256=digest(dest))
        print(key, len(prefixes), domain)
    save(tmp / "manifest.json", manifest)
    OUT.mkdir(exist_ok=True)
    for key in manifest:
        for ext in [".srs", ".json"]:
            shutil.copyfile(tmp / (key + ext), OUT / (key + ext))
    shutil.copyfile(tmp / "manifest.json", OUT / "manifest.json")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        build(Path(directory))
