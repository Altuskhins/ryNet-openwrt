#!/usr/bin/env python3
"""Pack ryNet OpenWrt 24.10 .ipk packages (rynet + luci-app-rynet) cleanly on Windows/Linux."""
import argparse
import gzip
import io
import os
import tarfile
import time
from pathlib import Path

TEXT_EXTS = {".sh", ".uc", ".init", ".hotplug", ".config", ".json", ".js", ".css", ".txt"}
TEXT_NAMES = {"luci.rynet", "rynet", "95-rynet", "control", "conffiles", "postinst", "prerm"}


def read_payload(path: Path, is_text: bool) -> bytes:
    data = path.read_bytes()
    if is_text:
        data = data.replace(b"\r\n", b"\n")
    return data


def add_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    if not arcname.startswith("./"):
        arcname = "./" + arcname.lstrip("/")
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = int(time.time())
    info.type = tarfile.REGTYPE
    tf.addfile(info, io.BytesIO(data))


def add_dir(tf: tarfile.TarFile, arcname: str, mode: int = 0o755) -> None:
    if not arcname.startswith("./"):
        arcname = "./" + arcname.lstrip("/")
    info = tarfile.TarInfo(name=arcname.rstrip("/"))
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = int(time.time())
    info.type = tarfile.DIRTYPE
    tf.addfile(info)


def make_targz(entries: list[tuple[str, bytes | None, int]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            seen_dirs: set[str] = set()
            for arc, data, mode in entries:
                arc = "./" + arc.lstrip("./")
                parts = arc.split("/")
                for i in range(2, len(parts) if data is not None else len(parts) + 1):
                    d = "/".join(parts[:i])
                    if d not in seen_dirs:
                        seen_dirs.add(d)
                        add_dir(tf, d, 0o755)
                if data is not None:
                    add_bytes(tf, arc, data, mode)
    return buf.getvalue()


def build_ipk(out_path: Path, control_fields: dict[str, str], data_entries: list[tuple[str, bytes | None, int]],
              conffiles: list[str] | None = None, postinst: str | None = None, prerm: str | None = None) -> None:
    data_tgz = make_targz(data_entries)
    installed_bytes = sum(len(d) for _, d, _ in data_entries if d is not None)
    control_fields = dict(control_fields)
    control_fields["Installed-Size"] = str((installed_bytes + 1023) // 1024)

    ctrl_lines = []
    for k, v in control_fields.items():
        ctrl_lines.append(f"{k}: {v}")
    ctrl_bytes = ("\n".join(ctrl_lines) + "\n").encode("utf-8")

    ctrl_entries: list[tuple[str, bytes | None, int]] = [("./control", ctrl_bytes, 0o644)]
    if conffiles:
        ctrl_entries.append(("./conffiles", ("\n".join(conffiles) + "\n").encode("utf-8"), 0o644))
    if postinst:
        ctrl_entries.append(("./postinst", postinst.replace("\r\n", "\n").encode("utf-8"), 0o755))
    if prerm:
        ctrl_entries.append(("./prerm", prerm.replace("\r\n", "\n").encode("utf-8"), 0o755))
    control_tgz = make_targz(ctrl_entries)

    outer_entries = [
        ("./debian-binary", b"2.0\n", 0o644),
        ("./control.tar.gz", control_tgz, 0o644),
        ("./data.tar.gz", data_tgz, 0o644),
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(make_targz(outer_entries))
    print(f"Packed {out_path.name}: {out_path.stat().st_size / 1024:.1f} KiB (installed ~{installed_bytes / 1024:.1f} KiB)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--binary", required=True)
    ap.add_argument("--arch", default="aarch64_cortex-a53")
    ap.add_argument("--version", default="0.1.0-1")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    repo = Path(args.repo)
    out_dir = Path(args.out_dir)
    bin_path = Path(args.binary)
    if not bin_path.is_file():
        raise SystemExit(f"Binary not found: {bin_path}")

    ow_rynet = repo / "openwrt" / "rynet" / "files"
    rynet_data = [
        ("./usr/bin/rynetd", bin_path.read_bytes(), 0o755),
        ("./etc/config/rynet", read_payload(ow_rynet / "rynet.config", True), 0o644),
        ("./etc/init.d/rynet", read_payload(ow_rynet / "rynet.init", True), 0o755),
        ("./etc/hotplug.d/iface/95-rynet", read_payload(ow_rynet / "rynet.hotplug", True), 0o755),
        ("./usr/share/rynet/uci2json.uc", read_payload(ow_rynet / "uci2json.uc", True), 0o755),
        ("./usr/share/rynet/sub-update.uc", read_payload(ow_rynet / "sub-update.uc", True), 0o755),
        ("./etc/rynet/subs", None, 0o700),
        ("./etc/rynet/plugins", None, 0o700),
    ]
    rynet_postinst = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
mkdir -p /etc/rynet/subs /etc/rynet/plugins /var/run/rynet /tmp/rynet/geo
/etc/init.d/rynet enable >/dev/null 2>&1 || true
if [ "$(uci -q get rynet.main.enabled || echo 0)" = "1" ] && [ -S /var/run/rynet/control.sock ]; then
	/etc/init.d/rynet reload >/dev/null 2>&1 || true
fi
exit 0
"""
    rynet_prerm = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ "$1" = "upgrade" ] && exit 0
/etc/init.d/rynet stop >/dev/null 2>&1 || true
/etc/init.d/rynet disable >/dev/null 2>&1 || true
exit 0
"""
    build_ipk(
        out_dir / f"rynet_{args.version}_{args.arch}.ipk",
        {
            "Package": "rynet",
            "Version": args.version,
            "Depends": "kmod-nft-tproxy, kmod-nft-socket, ip-full, nftables-json, ca-bundle, ucode, ucode-mod-uci, ucode-mod-fs",
            "Section": "net",
            "Architecture": args.arch,
            "License": "GPL-3.0-or-later",
            "Maintainer": "ryNet OpenWrt",
            "Description": "Lightweight transparent proxy daemon built on the ryNet Rust core (TPROXY TCP+UDP, SNI/QUIC, subnets, per-device routing, subscriptions).",
        },
        rynet_data,
        conffiles=["/etc/config/rynet"],
        postinst=rynet_postinst,
        prerm=rynet_prerm,
    )

    luci_root = repo / "openwrt" / "luci-app-rynet"
    luci_data: list[tuple[str, bytes | None, int]] = []
    for base, prefix in [(luci_root / "root", ""), (luci_root / "htdocs", "www")]:
        for path in sorted(base.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(base).as_posix()
            arc = f"./{prefix}/{rel}" if prefix else f"./{rel}"
            is_text = path.suffix in TEXT_EXTS or path.name in TEXT_NAMES
            mode = 0o755 if path.suffix in {".sh", ".uc"} else 0o644
            luci_data.append((arc, read_payload(path, is_text), mode))

    luci_postinst = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
"""
    luci_prerm = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
"""
    build_ipk(
        out_dir / f"luci-app-rynet_{args.version}_all.ipk",
        {
            "Package": "luci-app-rynet",
            "Version": args.version,
            "Depends": "rynet, luci-base, rpcd-mod-ucode",
            "Section": "luci",
            "Architecture": "all",
            "License": "GPL-3.0-or-later",
            "Maintainer": "ryNet OpenWrt",
            "Description": "LuCI web interface for ryNet OpenWrt client (Dashboard, Subscriptions, Subnets/SNI Routing, Per-Device Routing, Live Logs).",
        },
        luci_data,
        postinst=luci_postinst,
        prerm=luci_prerm,
    )


if __name__ == "__main__":
    main()
