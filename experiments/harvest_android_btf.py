#!/usr/bin/env python3
"""Harvest BTF blobs from Android ARM64 AVDs.

Boots Android Virtual Devices, pulls /sys/kernel/btf/vmlinux via adb,
captures kernel version, and optionally attempts LEMON memory dump.

Usage:
    python experiments/harvest_android_btf.py
    python experiments/harvest_android_btf.py --apis 34,35,36
    python experiments/harvest_android_btf.py --apis 35 --attempt-lemon
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

logger = logging.getLogger("harvest_android_btf")

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SystemImage:
    """Represents an installed or available Android system image."""

    api_level: int
    variant: str  # e.g. "google_apis", "default"
    abi: str  # e.g. "arm64-v8a"
    package: str  # full sdkmanager package string


@dataclass
class HarvestResult:
    """Outcome of harvesting one API level."""

    api_level: int
    kernel_version: str
    btf_path: str | None
    btf_size: int
    dump_path: str | None  # None if LEMON not attempted or failed
    lemon_status: str  # "not_attempted", "success", "sigill", "failed"
    kernel_info: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_APIS = [34, 35, 36]
_SCRIPT_DIR = Path(__file__).resolve().parent
_DEFAULT_OUTPUT_DIR = _SCRIPT_DIR / "android_btf"
_DEFAULT_LEMON_BIN = _SCRIPT_DIR / "dumps" / "tools" / "lemon.core.aarch64"
_ROOTABLE_VARIANTS = {"google_apis", "default"}
_ADB_BOOT_POLL_INTERVAL = 5  # seconds


# ---------------------------------------------------------------------------
# Prerequisite checks
# ---------------------------------------------------------------------------

def _find_android_home() -> str | None:
    """Return ANDROID_HOME, auto-detecting common macOS SDK locations."""
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if home and Path(home).is_dir():
        return home
    # Common macOS paths
    candidates = [
        Path.home() / "Library" / "Android" / "sdk",
        Path("/usr/local/share/android-commandlinetools"),
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return str(candidate)
    return None


def check_prerequisites() -> bool:
    """Verify adb, emulator, avdmanager are reachable.

    Returns True when all required tools are available on PATH or
    inside ANDROID_HOME.
    """
    android_home = _find_android_home()
    if android_home:
        # Ensure platform-tools and emulator dirs are on PATH for this process
        extra_paths = [
            os.path.join(android_home, "platform-tools"),
            os.path.join(android_home, "emulator"),
            os.path.join(android_home, "cmdline-tools", "latest", "bin"),
        ]
        os.environ["PATH"] = os.pathsep.join(extra_paths) + os.pathsep + os.environ.get("PATH", "")
        os.environ["ANDROID_HOME"] = android_home
        logger.info("ANDROID_HOME = %s", android_home)

    required = ["adb", "emulator", "avdmanager"]
    missing: list[str] = []
    for tool in required:
        if shutil.which(tool) is None:
            missing.append(tool)

    if missing:
        logger.error("Missing required tools: %s", ", ".join(missing))
        logger.error("Install the Android SDK command-line tools and ensure they are on PATH.")
        return False

    # Optional: sdkmanager (needed for auto-downloading images)
    if shutil.which("sdkmanager") is None:
        logger.warning("sdkmanager not found — cannot auto-download system images")

    logger.info("All prerequisites satisfied")
    return True


# ---------------------------------------------------------------------------
# System-image management
# ---------------------------------------------------------------------------

def list_available_system_images() -> list[SystemImage]:
    """Query sdkmanager for installed ARM64 system images."""
    sdkmanager = shutil.which("sdkmanager")
    if sdkmanager is None:
        logger.warning("sdkmanager not found; cannot list system images")
        return []

    try:
        result = subprocess.run(
            [sdkmanager, "--list", "--include_obsolete"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        logger.error("sdkmanager --list timed out")
        return []

    images: list[SystemImage] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        # Match lines like: system-images;android-35;google_apis;arm64-v8a
        if not line.startswith("system-images;android-"):
            continue
        parts = line.split("|")[0].strip().split(";")
        if len(parts) < 4:
            continue
        # parts: ["system-images", "android-35", "google_apis", "arm64-v8a"]
        api_str = parts[1].removeprefix("android-")
        variant = parts[2]
        abi = parts[3]
        if abi != "arm64-v8a":
            continue
        if variant not in _ROOTABLE_VARIANTS:
            continue
        try:
            api_level = int(api_str)
        except ValueError:
            continue
        package = ";".join(parts)
        images.append(SystemImage(api_level=api_level, variant=variant, abi=abi, package=package))

    logger.info("Found %d rootable ARM64 system images", len(images))
    return images


def ensure_system_image(api_level: int) -> bool:
    """Download the system image for *api_level* if it is not already installed.

    Returns True on success (or if already present).
    """
    package = f"system-images;android-{api_level};google_apis;arm64-v8a"
    sdkmanager = shutil.which("sdkmanager")
    if sdkmanager is None:
        logger.error("sdkmanager not found; cannot install %s", package)
        return False

    logger.info("Ensuring system image: %s", package)
    try:
        result = subprocess.run(
            [sdkmanager, package],
            capture_output=True,
            text=True,
            timeout=600,
            input="y\n",  # accept license
        )
    except subprocess.TimeoutExpired:
        logger.error("sdkmanager install timed out for %s", package)
        return False

    if result.returncode != 0:
        logger.error("sdkmanager install failed:\n%s\n%s", result.stdout, result.stderr)
        return False

    logger.info("System image ready: %s", package)
    return True


# ---------------------------------------------------------------------------
# AVD lifecycle
# ---------------------------------------------------------------------------

def create_avd(api_level: int) -> str:
    """Create (or overwrite) an AVD for the given API level.

    Returns the AVD name.
    """
    avd_name = f"pakunoda_btf_api{api_level}"
    package = f"system-images;android-{api_level};google_apis;arm64-v8a"

    logger.info("Creating AVD %s (package %s)", avd_name, package)
    result = subprocess.run(
        [
            "avdmanager", "create", "avd",
            "-n", avd_name,
            "-k", package,
            "-d", "pixel",
            "--force",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        input="no\n",  # "Do you wish to create a custom hardware profile?" → no
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"avdmanager create failed (rc={result.returncode}):\n"
            f"{result.stdout}\n{result.stderr}"
        )
    logger.info("AVD created: %s", avd_name)
    return avd_name


def boot_avd(avd_name: str, timeout: int = 300) -> subprocess.Popen:
    """Launch an AVD headless and wait until it has fully booted.

    Returns the emulator Popen handle.  Raises RuntimeError on timeout.
    """
    logger.info("Booting AVD %s (timeout %ds) …", avd_name, timeout)
    proc = subprocess.Popen(
        [
            "emulator", "-avd", avd_name,
            "-no-window",
            "-gpu", "swiftshader_indirect",
            "-no-audio",
            "-no-snapshot-load",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    deadline = time.monotonic() + timeout
    booted = False
    while time.monotonic() < deadline:
        time.sleep(_ADB_BOOT_POLL_INTERVAL)
        try:
            check = subprocess.run(
                ["adb", "shell", "getprop", "sys.boot_completed"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if check.stdout.strip() == "1":
                booted = True
                break
        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            pass
        # Check emulator is still alive
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Emulator exited prematurely (rc={proc.returncode}):\n{stderr}")

    if not booted:
        proc.terminate()
        proc.wait(timeout=15)
        raise RuntimeError(f"AVD {avd_name} did not boot within {timeout}s")

    logger.info("AVD %s booted successfully", avd_name)
    return proc


def shutdown_avd(proc: subprocess.Popen | None) -> None:
    """Shut down a running emulator cleanly."""
    logger.info("Shutting down emulator …")
    try:
        subprocess.run(["adb", "emu", "kill"], capture_output=True, timeout=15)
    except (subprocess.TimeoutExpired, subprocess.SubprocessError):
        pass

    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
    logger.info("Emulator stopped")


# ---------------------------------------------------------------------------
# ADB helpers
# ---------------------------------------------------------------------------

def _adb_root() -> bool:
    """Restart adbd as root.  Returns True on success."""
    result = subprocess.run(
        ["adb", "root"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    output = (result.stdout + result.stderr).lower()
    if "cannot run as root" in output or "adbd cannot run as root" in output:
        logger.error("adb root failed — image is not rootable:\n%s", result.stdout)
        return False
    # Give adbd time to restart
    time.sleep(3)
    logger.info("adb running as root")
    return True


def _adb_shell(cmd: str, timeout: int = 30) -> subprocess.CompletedProcess:
    """Run a single shell command via adb and return the result."""
    return subprocess.run(
        ["adb", "shell", cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


# ---------------------------------------------------------------------------
# BTF + kernel info
# ---------------------------------------------------------------------------

def pull_btf(output_path: Path) -> bool:
    """Pull /sys/kernel/btf/vmlinux from the device.

    Returns True if a non-empty BTF blob was saved.
    """
    if not _adb_root():
        return False

    # Check existence first
    check = _adb_shell("ls -la /sys/kernel/btf/vmlinux")
    if check.returncode != 0 or "No such file" in check.stdout:
        logger.warning("BTF not present on this kernel (/sys/kernel/btf/vmlinux missing)")
        return False

    output_path.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["adb", "pull", "/sys/kernel/btf/vmlinux", str(output_path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        logger.error("adb pull BTF failed:\n%s\n%s", result.stdout, result.stderr)
        return False

    size = output_path.stat().st_size if output_path.exists() else 0
    if size == 0:
        logger.warning("BTF file pulled but is empty")
        return False

    logger.info("BTF pulled: %s (%d bytes)", output_path, size)
    return True


def capture_kernel_info() -> dict:
    """Gather kernel and build metadata from the running device."""
    info: dict = {}
    commands = {
        "uname": "uname -a",
        "proc_version": "cat /proc/version",
        "sdk_level": "getprop ro.build.version.sdk",
        "build_fingerprint": "getprop ro.build.fingerprint",
        "kernel_version_code": "getprop ro.kernel.version",
        "btf_ls": "ls -la /sys/kernel/btf/vmlinux 2>/dev/null || echo NOT_PRESENT",
        "config_btf": "zcat /proc/config.gz 2>/dev/null | grep CONFIG_DEBUG_INFO_BTF || echo UNAVAILABLE",
    }
    for key, cmd in commands.items():
        try:
            result = _adb_shell(cmd, timeout=15)
            info[key] = result.stdout.strip()
        except (subprocess.TimeoutExpired, subprocess.SubprocessError) as exc:
            info[key] = f"ERROR: {exc}"
    return info


# ---------------------------------------------------------------------------
# LEMON memory dump attempt
# ---------------------------------------------------------------------------

def attempt_lemon_dump(output_path: Path, lemon_bin: Path) -> str:
    """Try to capture a memory dump via LEMON on the device.

    Returns a status string: "success", "sigill", "failed", or
    "binary_not_found".
    """
    if not lemon_bin.is_file():
        logger.error("LEMON binary not found at %s", lemon_bin)
        return "binary_not_found"

    if not _adb_root():
        return "failed"

    # Set SELinux to permissive
    _adb_shell("setenforce 0", timeout=10)
    time.sleep(1)

    # Push LEMON binary
    push = subprocess.run(
        ["adb", "push", str(lemon_bin), "/data/local/tmp/lemon"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if push.returncode != 0:
        logger.error("Failed to push LEMON binary:\n%s", push.stderr)
        return "failed"

    _adb_shell("chmod +x /data/local/tmp/lemon", timeout=10)

    # Run LEMON
    logger.info("Running LEMON memory dump (this may take several minutes) …")
    try:
        dump_result = _adb_shell(
            "/data/local/tmp/lemon -f lime -o /data/local/tmp/dump.lime",
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        logger.error("LEMON timed out after 600s")
        return "failed"

    combined_output = (dump_result.stdout + dump_result.stderr).lower()
    if "illegal instruction" in combined_output or "sigill" in combined_output:
        logger.warning("LEMON terminated with SIGILL (illegal instruction)")
        return "sigill"

    if dump_result.returncode != 0:
        logger.error(
            "LEMON failed (rc=%d):\nstdout: %s\nstderr: %s",
            dump_result.returncode,
            dump_result.stdout,
            dump_result.stderr,
        )
        return "failed"

    # Pull the dump
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pull = subprocess.run(
        ["adb", "pull", "/data/local/tmp/dump.lime", str(output_path)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if pull.returncode != 0:
        logger.error("Failed to pull dump file:\n%s", pull.stderr)
        return "failed"

    size = output_path.stat().st_size if output_path.exists() else 0
    if size == 0:
        logger.warning("LEMON dump pulled but is empty")
        return "failed"

    logger.info("LEMON dump saved: %s (%d bytes)", output_path, size)
    return "success"


# ---------------------------------------------------------------------------
# Orchestration: harvest one API level
# ---------------------------------------------------------------------------

def harvest_one_api(
    api_level: int,
    output_dir: Path,
    attempt_lemon: bool,
    lemon_bin: Path,
    boot_timeout: int,
) -> HarvestResult | None:
    """Harvest BTF (and optionally a LEMON dump) for one API level.

    Returns a HarvestResult on completion, or None if the API level
    could not be processed at all (e.g. image unavailable, boot failure).
    """
    logger.info("=" * 60)
    logger.info("Harvesting API level %d", api_level)
    logger.info("=" * 60)

    # Ensure system image is available
    if not ensure_system_image(api_level):
        logger.error("System image unavailable for API %d — skipping", api_level)
        return None

    # Create AVD
    try:
        avd_name = create_avd(api_level)
    except RuntimeError as exc:
        logger.error("AVD creation failed for API %d: %s", api_level, exc)
        return None

    # Boot
    proc: subprocess.Popen | None = None
    try:
        proc = boot_avd(avd_name, timeout=boot_timeout)
    except RuntimeError as exc:
        logger.error("Boot failed for API %d: %s", api_level, exc)
        shutdown_avd(proc)
        return None

    try:
        # Kernel info
        kernel_info = capture_kernel_info()
        kernel_version = kernel_info.get("uname", "unknown")

        # Pull BTF
        btf_filename = f"android_btf_api{api_level}.btf"
        btf_path = output_dir / btf_filename
        btf_ok = pull_btf(btf_path)
        btf_size = btf_path.stat().st_size if btf_ok and btf_path.exists() else 0

        # LEMON
        lemon_status = "not_attempted"
        dump_path: str | None = None
        if attempt_lemon:
            dump_filename = f"android_dump_api{api_level}.lime"
            dump_file = output_dir / dump_filename
            lemon_status = attempt_lemon_dump(dump_file, lemon_bin)
            if lemon_status == "success":
                dump_path = str(dump_file)

        result = HarvestResult(
            api_level=api_level,
            kernel_version=kernel_version,
            btf_path=str(btf_path) if btf_ok else None,
            btf_size=btf_size,
            dump_path=dump_path,
            lemon_status=lemon_status,
            kernel_info=kernel_info,
        )

        # Write metadata sidecar
        meta_path = output_dir / f"android_btf_api{api_level}.meta.json"
        meta_path.write_text(json.dumps(asdict(result), indent=2) + "\n")
        logger.info("Metadata written: %s", meta_path)

        return result

    finally:
        shutdown_avd(proc)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Harvest BTF blobs from Android ARM64 AVDs.",
    )
    parser.add_argument(
        "--apis",
        type=str,
        default=",".join(str(a) for a in _DEFAULT_APIS),
        help="Comma-separated API levels to harvest (default: %(default)s)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=_DEFAULT_OUTPUT_DIR,
        help="Directory for BTF blobs and metadata (default: %(default)s)",
    )
    parser.add_argument(
        "--attempt-lemon",
        action="store_true",
        help="Also attempt a LEMON memory dump from each AVD",
    )
    parser.add_argument(
        "--lemon-bin",
        type=Path,
        default=_DEFAULT_LEMON_BIN,
        help="Path to the LEMON aarch64 binary (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="Boot timeout in seconds per AVD (default: %(default)d)",
    )
    parser.add_argument(
        "--list-images",
        action="store_true",
        help="List available rootable ARM64 system images and exit",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%H:%M:%S",
    )

    if not check_prerequisites():
        return 1

    if args.list_images:
        images = list_available_system_images()
        for img in images:
            print(f"  API {img.api_level:3d}  {img.variant:20s}  {img.package}")
        return 0

    api_levels: list[int] = []
    for token in args.apis.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            api_levels.append(int(token))
        except ValueError:
            logger.error("Invalid API level: %r", token)
            return 1

    if not api_levels:
        logger.error("No API levels specified")
        return 1

    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    results: list[HarvestResult] = []
    failures: list[int] = []

    for api in api_levels:
        result = harvest_one_api(
            api_level=api,
            output_dir=output_dir,
            attempt_lemon=args.attempt_lemon,
            lemon_bin=args.lemon_bin,
            boot_timeout=args.timeout,
        )
        if result is not None:
            results.append(result)
        else:
            failures.append(api)

    # Summary
    logger.info("=" * 60)
    logger.info("HARVEST SUMMARY")
    logger.info("=" * 60)
    for r in results:
        btf_status = f"{r.btf_size:,} bytes" if r.btf_path else "NOT PRESENT"
        logger.info(
            "  API %d: BTF=%s  LEMON=%s  kernel=%s",
            r.api_level,
            btf_status,
            r.lemon_status,
            r.kernel_version[:60],
        )
    if failures:
        logger.warning("  Failed API levels: %s", failures)

    # Write aggregate summary
    summary_path = output_dir / "harvest_summary.json"
    summary = {
        "results": [asdict(r) for r in results],
        "failures": failures,
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    logger.info("Summary written: %s", summary_path)

    return 1 if failures and not results else 0


if __name__ == "__main__":
    sys.exit(main())
