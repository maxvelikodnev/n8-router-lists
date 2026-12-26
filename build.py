"""Generate one binary per service, preserving scoped network rules."""
import hashlib
import ipaddress
import json
import pathlib
import shutil
import subprocess
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / "release"
FIELDS = {"ip_cidr", "domain", "domain_suffix", "domain_keyword", "domain_regex"}


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def save(file, data):
    file.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def decode(file):
    plain = file.with_suffix(".decoded.json")
    subprocess.run(["sing-box", "rule-set", "decompile", file, "-o", plain], check=True)
    return json.loads(plain.read_text())["rules"]


def merge(rules):
    groups = defaultdict(lambda: defaultdict(set))
    for rule in rules:
        if set(rule) - FIELDS - {"network", "port_range"} or not FIELDS.intersection(rule):
            raise ValueError("Unexpected rule type")
        scope = {k: rule[k] for k in ("network", "port_range") if k in rule}
        if scope and (scope.get("network") != "udp" or
                      scope.get("port_range") not in ("50000:65535", "19000:20000") or
                      set(rule) != {"network", "port_range", "ip_cidr"}):
            raise ValueError("Unknown restrictions")
        group = groups[json.dumps(scope, sort_keys=True)]
        for key in FIELDS.intersection(rule):
            entries = rule[key]
            for val in entries if isinstance(entries, list) else [entries]:
                if not isinstance(val, str) or not val.strip() or val in (".", "*"):
                    raise ValueError("Invalid entry")
                if key == "ip_cidr":
                    val = ipaddress.ip_network(val)
                    if not val.is_global or val.is_multicast or val.prefixlen < (8 if val.version == 4 else 16):
                        raise ValueError(f"Unsafe prefix {val}")
                group[key].add(val)
    result = []
    for scope, fields in sorted(groups.items()):
        for key, values in sorted(fields.items()):
            if key == "ip_cidr":
                items = [str(net) for v in (4, 6) for net in ipaddress.collapse_addresses(
                    n for n in values if n.version == v)]
            else:
                items = sorted(values)
            if items:
                result.append({**json.loads(scope), key: items})
    if not result:
        raise ValueError("Empty list")
    return result


def build(tmp):
    cfg = json.loads((ROOT / "upstreams.json").read_text())
    previous = OUT / "manifest.json"
    old = json.loads(previous.read_text()) if previous.exists() else {}
    recipe = digest(pathlib.Path(__file__))

    def service(key):
        sources, files = {}, []
        for source, pattern in cfg["sources"].items():
            url = pattern.format(id=key)
            f = tmp / f"{key}-{source}.srs"
            subprocess.run(["curl", "--proto", "=https", "-fsSL", "--retry", "3",
                            "--max-time", "45", "--max-filesize", "8388608", url, "-o", f], check=True)
            sources[source] = dict(url=url, sha256=digest(f))
            files.append(f)
        src, dest = tmp / (key + ".json"), tmp / (key + ".srs")
        prior = old.get(key, {})
        cached = OUT / dest.name
        domain = cfg["services"][key]
        if (prior.get("sources") == sources and prior.get("recipe") == recipe
                and prior.get("domain") == domain and cached.exists()
                and digest(cached) == prior.get("sha256")):
            shutil.copyfile(cached, dest)
            return key, prior
        rules = merge([rule for file in files for rule in merge(decode(file))])
        if domain and [r for r in rules if "ip_cidr" not in r] != [{"domain_suffix": [domain]}]:
            raise ValueError(f"{key}: unexpected provider domain")
        save(src, {"version": 3, "rules": rules})
        subprocess.run(["sing-box", "rule-set", "compile", src, "-o", dest], check=True)
        checked = merge(decode(dest))
        if checked != rules:
            raise ValueError(f"{key}: failed round trip")
        nets = sum(len(r.get("ip_cidr", [])) for r in rules)
        names = sum(len(r.get(k, [])) for r in rules for k in FIELDS - {"ip_cidr"})
        print(key, names, nets)
        return key, dict(recipe=recipe, sources=sources, networks=nets, domains=names,
                         domain=domain, sha256=digest(dest))

    with ThreadPoolExecutor(5) as pool:
        manifest = dict(pool.map(service, cfg["services"]))
    OUT.mkdir(exist_ok=True)
    for key in manifest:
        shutil.copyfile(tmp / (key + ".srs"), OUT / (key + ".srs"))
    save(OUT / "manifest.json", manifest)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        build(pathlib.Path(directory))
