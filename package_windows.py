#!/usr/bin/env python3
import argparse
import os
import plistlib
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path


def extract_archive(archive, destination):
    destination = destination.resolve()
    with zipfile.ZipFile(archive) as source:
        for entry in source.infolist():
            relative = Path(entry.filename)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(f"Unsafe archive path: {entry.filename}")
            target = (destination / relative).resolve()
            if target != destination and destination not in target.parents:
                raise ValueError(f"Unsafe archive path: {entry.filename}")
            mode = entry.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"Symbolic links are not supported: {entry.filename}")
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(entry) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            permissions = stat.S_IMODE(mode)
            if permissions:
                target.chmod(permissions)


def find_target_app(root):
    apps = [path for path in (root / "Payload").glob("*.app") if path.is_dir()]
    if len(apps) != 1:
        raise ValueError(f"Expected one Payload/*.app in the target IPA, found {len(apps)}")
    return apps[0]


def find_helper_app(root):
    candidates = [root / "FairPlayed.app", root / "Payload" / "FairPlayed.app"]
    candidates.extend(path for path in root.glob("*/FairPlayed.app") if path.is_dir())
    apps = []
    for path in candidates:
        if path.is_dir() and path not in apps:
            apps.append(path)
    if len(apps) != 1:
        raise ValueError(f"Expected one FairPlayed.app in the helper archive, found {len(apps)}")
    return apps[0]


def bundle_executable(app):
    with (app / "Info.plist").open("rb") as source:
        info = plistlib.load(source)
    name = info.get("CFBundleExecutable")
    if not name or not (app / name).is_file():
        raise ValueError(f"Missing executable in {app}")
    return name


def contained_path(root, relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Unsafe SINF path: {relative}")
    result = (root / path).resolve()
    if root.resolve() not in result.parents:
        raise ValueError(f"Unsafe SINF path: {relative}")
    return result


def replicate_sinfs(app):
    manifest_path = app / "SC_Info" / "Manifest.plist"
    if not manifest_path.is_file():
        return 0
    with manifest_path.open("rb") as source:
        manifest = plistlib.load(source)
    sinf_paths = manifest.get("SinfPaths", [])
    if not sinf_paths:
        raise ValueError("SC_Info/Manifest.plist has no SinfPaths")
    main_sinf = contained_path(app, sinf_paths[0])
    if not main_sinf.is_file():
        raise ValueError(f"Missing main SINF: {sinf_paths[0]}")
    replicated = 0
    for relative in manifest.get("SinfReplicationPaths", []):
        if str(relative).startswith("Watch/"):
            continue
        destination = contained_path(app, relative)
        if destination.exists():
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(main_sinf, destination)
        replicated += 1
    return replicated


def add_file(archive, path, relative, executable=False):
    info = zipfile.ZipInfo(relative.as_posix())
    info.create_system = 3
    info.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o755 if executable else 0o644
    info.external_attr = (stat.S_IFREG | mode) << 16
    with path.open("rb") as source, archive.open(info, "w") as destination:
        shutil.copyfileobj(source, destination)


def package(helper, target_ipa, output, force=False):
    target_ipa = target_ipa.resolve()
    output = output.resolve()
    if output.exists() and not force:
        raise FileExistsError(f"Output already exists: {output}; use --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="fairplayed-package-") as temporary:
        work = Path(temporary)
        helper_root = work / "helper"
        helper_root.mkdir()
        if helper.is_dir():
            helper_app = helper
        else:
            extract_archive(helper, helper_root)
            helper_app = find_helper_app(helper_root)

        target_root = work / "target"
        target_root.mkdir()
        extract_archive(target_ipa, target_root)
        target_app = find_target_app(target_root)
        target_executable = bundle_executable(target_app)
        helper_executable = bundle_executable(helper_app)

        output_app = work / "ipa" / "Payload" / "FairPlayed.app"
        shutil.copytree(helper_app, output_app)
        embedded = output_app / "EmbeddedPayload" / target_app.stem
        shutil.copytree(target_app, embedded)
        shutil.rmtree(embedded / "Watch", ignore_errors=True)
        replicated = replicate_sinfs(embedded)

        with zipfile.ZipFile(output, "w", allowZip64=True) as archive:
            for path in sorted(output_app.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(work / "ipa")
                executable = path == output_app / helper_executable
                add_file(archive, path, relative, executable=executable)

        with zipfile.ZipFile(output) as archive:
            damaged = archive.testzip()
            if damaged:
                raise ValueError(f"Corrupt output member: {damaged}")
            names = set(archive.namelist())
            required = {
                f"Payload/FairPlayed.app/{helper_executable}",
                f"Payload/FairPlayed.app/EmbeddedPayload/{target_app.stem}/{target_executable}",
            }
            missing = required - names
            if missing:
                raise ValueError(f"Output is missing: {sorted(missing)}")

    print(f"Embedded target: {target_app.stem}")
    print(f"Replicated SINFs: {replicated}")
    print(f"Created unsigned IPA: {output}")
    print("Sign FairPlayed-DICE with your own Apple account, then install it and tap Export Embedded.")


def main():
    parser = argparse.ArgumentParser(description="Embed an encrypted App Store IPA into an unsigned FairPlayed helper")
    parser.add_argument("--app", required=True, type=Path, help="FairPlayed.app directory or CI helper ZIP")
    parser.add_argument("--ipa", required=True, type=Path, help="Encrypted target App Store IPA")
    parser.add_argument("--output", type=Path, help="Unsigned output IPA")
    parser.add_argument("--force", action="store_true", help="Replace an existing output IPA")
    args = parser.parse_args()
    if not args.app.exists():
        parser.error(f"Helper does not exist: {args.app}")
    if not args.ipa.is_file():
        parser.error(f"Target IPA does not exist: {args.ipa}")
    output = args.output or Path.cwd() / f"FairPlayed-{args.ipa.stem}-unsigned.ipa"
    try:
        package(args.app, args.ipa, output, force=args.force)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
