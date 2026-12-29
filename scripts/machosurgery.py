#!/usr/bin/env python3
"""
machosurgery.py — strip previously-injected tweak load commands from a Mach-O
and add a fresh one. Handles FAT (arm64 + arm64e) binaries via LIEF.

Usage:
    machosurgery.py <executable> <add_dylib_name> [strip_name ...]

  <executable>      path to the app's main Mach-O (all slices processed)
  <add_dylib_name>  basename to add as @executable_path/<name> (LC_LOAD_DYLIB)
  [strip_name ...]  basenames of previously-injected dylibs whose load commands
                    should be removed first (the add_dylib_name is always
                    stripped before re-adding, so a re-run stays idempotent)

Only load commands whose target basename matches add_dylib_name or one of the
strip_names are touched; system/framework dylibs are left alone. Re-signing is
done by the caller (ldid), so the stale code-signature command is fine here.

NOTE: not yet verified on an arm64e binary in this environment — confirm on the
first CI run (check the app still launches after sideload).
"""
import sys

try:
    import lief
except ImportError:
    sys.stderr.write("lief is required: pip3 install 'lief>=0.14'\n")
    sys.exit(2)


def process(binary, add_name, strip_names):
    add_path = "@executable_path/" + add_name
    strip_set = set(strip_names) | {add_name}

    removed = []
    for cmd in list(binary.commands):
        if isinstance(cmd, lief.MachO.DylibCommand):
            base = cmd.name.split("/")[-1]
            if base in strip_set:
                binary.remove(cmd)
                removed.append(cmd.name)
    binary.add_library(add_path)
    return removed


def main():
    if len(sys.argv) < 3:
        sys.stderr.write(__doc__)
        sys.exit(2)
    exe = sys.argv[1]
    add_name = sys.argv[2]
    strip_names = sys.argv[3:]

    fat = lief.MachO.parse(exe)
    if fat is None:
        sys.stderr.write("failed to parse %s\n" % exe)
        sys.exit(1)

    slices = list(fat)  # FatBinary iterates its slices; a thin binary yields one
    for b in slices:
        cpu = getattr(b.header, "cpu_type", "?")
        removed = process(b, add_name, strip_names)
        print("slice %s: removed %d load command(s) %s; added @executable_path/%s"
              % (cpu, len(removed), removed, add_name))

    fat.write(exe)
    print("wrote %s" % exe)


if __name__ == "__main__":
    main()
