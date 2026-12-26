"""Build Windows notices offline from locked crates. Requires Python >=3.11.

Run cargo fetch --locked --target x86_64-pc-windows-msvc first. Cargo's
normal+build tree is a conservative inventory, not a binary symbol scan.
Only public, checksum-verified registry archives supply crate contents.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import tomllib


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TARGET = "x86_64-pc-windows-msvc"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LIBUSB = "libusb1-sys-0.7.0"
OPTION = "option-ext-0.2.0"
ASSETS = "gpui-kit-assets-1.1.0"
RETAINED = {
    "close", "dash", "github", "inspector", "resize-corner", "sort-ascending",
    "sort-descending", "star-fill", "window-close", "window-maximize",
    "window-minimize", "window-restore",
}

# Crates missing root license files. For dual-licensed packages in this set
# we use Apache-2.0. Do not silently extend exceptions to another version.
APACHE = {
    "lyon_geom-1.0.20", "lyon_path-1.0.19", "mac-0.1.1",
    "profiling-1.0.18", "profiling-procmacros-1.0.18", "svg_fmt-0.4.5",
}
ACCESSKIT = {
    "accesskit-0.24.1", "accesskit_consumer-0.38.0", "accesskit_windows-0.34.0",
}
KIT = {"gpui-kit-1.1.0", ASSETS}
I18N = {"rust-i18n-macro-4.2.4", "rust-i18n-support-4.2.4"}
SOURCE_BLOCKS = {
    "clap_derive-4.6.9": "src/lib.rs",
    "futures-channel-0.3.34": "src/mpsc/queue.rs",
    "image-0.25.10": "src/codecs/jpeg/transform.rs",
    "color_quant-1.1.0": "src/lib.rs",
}
SOURCES = {
    LIBUSB: {
        "Cargo.toml", "build.rs", "src/lib.rs", "libusb/AUTHORS", "libusb/COPYING",
        "libusb/libusb/core.c", "libusb/libusb/libusb.h", "libusb/libusb/version.h",
        "libusb/libusb/os/windows_winusb.c", "libusb/libusb/os/windows_usbdk.c",
    },
    OPTION: {"Cargo.toml", "LICENSE.txt", "src/lib.rs", "src/impl.rs"},
}
SUPPLEMENTS = {
    "accesskit-chromium": "AccessKit/accesskit/blob/a55d3e1a18bb9ef0e4bccc9083fb13c3e0ad8969/LICENSE.chromium",
    "accesskit-MIT": "AccessKit/accesskit/blob/a55d3e1a18bb9ef0e4bccc9083fb13c3e0ad8969/LICENSE-MIT",
    "taffy-MIT": "DioxusLabs/taffy/blob/d0ab9cf7344d702d2d24774d31e5237bde989c14/LICENSE",
    "slug-MIT": "EricLengyel/Slug/blob/be3c13eb7d63f9e8aa5c583e42d92c374cb91d98/LICENSE-MIT",
    "terminal-MIT": "microsoft/terminal/blob/1283c0f5b99a2961673249fa77c6b986efb5086c/LICENSE",
}
NOTICE = re.compile(
    r"(?:license|licence|unlicense|notice|copyright|copying|authors|acknowledg|patent)",
    re.I,
)
COPYRIGHT = re.compile(rb"^\s*(?://!?|/\*|\*)\s*(Copyright [^\r\n]{2,220})\r?$", re.M)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8").strip()


def graph():
    opts = ("--locked", "--offline", "--color", "never")
    metadata = json.loads(run("cargo", "metadata", *opts, "--format-version", "1",
                              "--filter-platform", TARGET))
    tree = run("cargo", "tree", *opts, "--target", TARGET, "--workspace",
               "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    keys = set()
    for line in tree.splitlines():
        if line.strip():
            m = re.match(r"^(\S+) v(\S+)", line)
            require(m, "Unrecognized cargo tree output")
            keys.add(m.groups())
    packages = {}
    version = None
    for package in metadata["packages"]:
        key = package["name"], package["version"]
        if key not in keys:
            continue
        if package["id"] in metadata["workspace_members"]:
            if package["name"] == "wch-ble-gui":
                version = package["version"]
            continue
        require(package["source"] == REGISTRY and package["license"],
                f"Review non-registry source or missing license for {key}")
        require(key not in packages, f"Ambiguous package {key}")
        packages[key] = package
    require(version and len(keys) == len(packages) + len(metadata["workspace_members"]),
            "Cargo metadata and workspace tree disagree")
    features = {node["id"]: node["features"] for node in metadata["resolve"]["nodes"]}
    usb = packages["libusb1-sys", "0.7.0"]
    require("vendored" in features[usb["id"]], "Review libusb linkage")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"]
                 if p.get("source") == REGISTRY}
    return version, [(packages[k], checksums[k]) for k in sorted(packages)]


def collect(package, digest, dest):
    """Use Cargo's standard registry layout. Never copy a local working tree."""
    name = package["name"] + "-" + package["version"]
    registry = Path(package["manifest_path"]).parent.parent
    path = registry.parent.parent / "cache" / registry.name / (name + ".crate")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, f"Bad checksum for {name}")
    files, headers, icons = {}, set(), set()
    missing = SOURCES.get(name, set()).copy()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            prefix, _, rel = member.name.partition("/")
            require(prefix == name and rel, f"Unexpected archive layout in {name}")
            missing.discard(rel)
            if name == ASSETS and rel.startswith("assets/icons/") and rel.endswith(".svg"):
                icons.add(Path(rel).stem)
            if rel == package["license_file"] or (
                ("/" not in rel or rel.startswith(("src/", "libusb/")))
                and NOTICE.match(rel.rsplit("/", 1)[-1])
            ):
                files[rel] = archive.extractfile(member).read().decode()
            elif rel.startswith("src/") and rel.endswith((".rs", ".hlsl")):
                data = archive.extractfile(member).read()
                if b"Copyright " in data:
                    headers.update(x.decode() for x in COPYRIGHT.findall(data))
                if SOURCE_BLOCKS.get(name) == rel:
                    if data.startswith(b"// Copyright"):
                        comment = data.decode().split("\n\n", 1)[0]
                        require(all(line.startswith("//") for line in comment.splitlines()),
                                f"Review {name} {rel}")
                    else:
                        start, end, _ = data.partition(b"*/")
                        require(end and start.startswith(b"/*"), f"Review {name} {rel}")
                        comment = (start + end).decode()
                    files[rel + " (notice)"] = comment
            elif name == ASSETS and rel == "lucide.json":
                files[rel] = archive.extractfile(member).read().decode()
    if name == ASSETS:
        lucide = json.loads(files["lucide.json"])
        require(lucide["version"] == "1.43.0" and lucide["icon_count"] == 1818
                and RETAINED <= icons and len(icons) == 1830 and "LICENSE-LUCIDE" in files,
                "Review GPUI Kit icon bundle")
    if name in SOURCE_BLOCKS:
        require(SOURCE_BLOCKS[name] + " (notice)" in files, f"Review {name} notice")
    if name in SOURCES:
        require(not missing, f"Missing sources in {name}: {sorted(missing)}")
        (dest / "sources" / path.name).write_bytes(raw)
    if headers:
        files["source copyright lines"] = "\n".join(sorted(headers))
    return files


def supplement(crates, rust):
    def attach(name, source):
        crates[name]["https://github.com/" + SUPPLEMENTS[source]] = (
            HERE / "licenses" / (source + ".txt")
        ).read_text(encoding="utf-8")

    for name in APACHE:
        crates[name]["Apache-2.0 (standard terms)"] = (
            rust / "licenses/Apache-2.0.txt"
        ).read_text(encoding="utf-8")
    for name in KIT:
        crates[name]["GPUI Kit workspace LICENSE-APACHE"] = crates["gpui-base-1.1.0"]["LICENSE-APACHE"]
    for name in I18N:
        crates[name]["rust-i18n workspace LICENSE"] = crates["rust-i18n-4.2.4"]["LICENSE"]
    for name in ACCESSKIT:
        attach(name, "accesskit-MIT")
        attach(name, "accesskit-chromium")
    attach("taffy-0.16.1", "taffy-MIT")
    attach("gpui-0.3.0", "terminal-MIT")
    attach("gpui_renderer_d3d11-0.3.0", "terminal-MIT")
    attach("gpui_renderer_d3d11-0.3.0", "slug-MIT")
    # No standalone license text or copyright header in this crate. Preserve
    # its published author names and provide unpersonalized MIT terms.
    crates["seahash-4.1.0"]["MIT (standard terms, authors in Cargo.toml: ticki, Tom Almeida)"] = (
        HERE / "licenses/accesskit-MIT.txt"
    ).read_text(encoding="utf-8")


def inventory(dest, packages, crates):
    rows = ["name\tversion\tlicense\tcrate_sha256\ttexts\tcrate"]
    texts = {}
    for package, digest in packages:
        name, version = package["name"], package["version"]
        key = name + "-" + version
        require(any(re.match(r"license|licence|unlicense|copying", k, re.I)
                    or k.startswith(("https://", "Apache-2.0", "MIT ("))
                    or "workspace LICENSE" in k for k in crates[key]),
                f"Missing license in {key}")
        ids = []
        for source, body in sorted(crates[key].items()):
            require(body.strip(), f"Empty license or notice in {key} {source}")
            label, references = texts.setdefault(body, (f"L{len(texts) + 1:04d}", []))
            references.append(f"{key} / {source}")
            ids.append(label)
        rows.append("\t".join([name, version, package["license"], digest, ",".join(ids),
                               f"https://crates.io/crates/{name}/{version}"]))
    write(dest, "DEPENDENCIES.tsv", "\n".join(rows))
    blocks = [f"===== {label} =====\n" + "\n".join(refs) + "\n\n" + body
              for body, (label, refs) in texts.items()]
    write(dest, "LICENSES.txt", "\n\n".join(blocks))


def write(dest, name, value):
    (dest / name).write_text(value + "\n", encoding="utf-8", newline="\n")


def generate(dest):
    version, packages = graph()
    (dest / "sources").mkdir()
    rust = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust"
    crates = {p["name"] + "-" + p["version"]: collect(p, digest, dest)
              for p, digest in packages}
    require(SOURCES.keys() <= crates.keys() and SOURCE_BLOCKS.keys() <= crates.keys(),
            "Review version-specific notices and source archives")
    supplement(crates, rust)
    inventory(dest, packages, crates)
    (dest / "COPYRIGHT-library.html").write_bytes((rust / "COPYRIGHT-library.html").read_bytes())
    (dest / "LGPL-2.1.txt").write_bytes(crates[LIBUSB]["libusb/COPYING"].encode())
    nordic = (HERE / "licenses/nordic-BSD-3-Clause.txt").read_text(encoding="utf-8").strip()
    require(hashlib.sha256(nordic.encode()).hexdigest() ==
            "1aa0bd572f4e3aa4d958687f5e114e888614e651c476d1657dd814f2f743f9ca",
            "Review Nordic Semiconductor attribution")
    write(dest, "NORDIC.txt", nordic)
    for file in ("README.txt", "RELINK.md"):
        value = (HERE / (file + ".in")).read_text(encoding="utf-8")
        value = value.replace("@VERSION@", version).replace("@COUNT@", str(len(crates)))
        value = value.replace("@ICONS@", ", ".join(sorted(RETAINED)))
        write(dest, file, value.rstrip())
    return len(crates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Windows package root")
    out = parser.parse_args().out
    out.mkdir(parents=True, exist_ok=True)
    dest = out / "notices"
    require(not dest.exists(), "Use a clean package root without notices/")
    with tempfile.TemporaryDirectory(dir=out) as stage:
        folder = Path(stage) / "notices"
        folder.mkdir()
        count = generate(folder)
        folder.rename(dest)
    print(f"Generated notices for {count} crates and 2 corresponding source archives.")


if __name__ == "__main__":
    main()
