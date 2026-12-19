"""Client enrollment: make an attested `*-sk` key on the one plugged authenticator, named in every prompt.

ssh-keygen asks "Enter PIN for authenticator" and says "touch your authenticator", which does not tell
which device when one owns several. `keygen` refuses unless exactly one FIDO authenticator is plugged,
makes ssh-keygen read the PIN through hwssh as askpass (`SSH_ASKPASS_REQUIRE=force`), and rewrites both
messages with the device's name, e.g. "YubiKey 5C NFC (serial 20154023)".
"""

from __future__ import annotations

import getpass
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ASKPASS_ENV = "HWSSH_ASKPASS_DEVICE"  # set: this process is ssh-keygen's askpass for that device
MIN_PIN = 4  # CTAP2 minimum: a shorter PIN would only spend one of the authenticator's attempts


class KeygenError(Exception):
    pass


def fido_devices() -> list[str]:
    """Product names of the plugged FIDO HID authenticators."""
    from fido2.hid import CtapHidDevice

    return [d.descriptor.product_name or "FIDO authenticator" for d in CtapHidDevice.list_devices()]


def yubikey_label() -> str | None:
    """`YubiKey 5C NFC (serial 20154023)` from `ykman list`, when ykman sees exactly one YubiKey."""
    if not shutil.which("ykman"):
        return None
    r = subprocess.run(["ykman", "list"], capture_output=True, text=True, check=False)
    lines = [line for line in r.stdout.splitlines() if line.strip()]
    if r.returncode != 0 or len(lines) != 1:
        return None
    m = re.match(r"(.+?) \([\d.]+\).*Serial: (\d+)", lines[0])
    return f"{m.group(1)} (serial {m.group(2)})" if m else None


def device_label() -> str:
    """The one plugged authenticator's name; refuses none or several (which one would ssh-keygen use?)."""
    devices = fido_devices()
    if len(devices) != 1:
        found = ", ".join(devices) if devices else "none"
        raise KeygenError(f"plug in exactly one FIDO authenticator (found: {found})")
    return yubikey_label() or devices[0]


def name_device(text: str, device: str) -> str:
    """ssh-keygen's words for the device, replaced by its name."""
    text = re.sub(r"Enter PIN for authenticator", f"Enter PIN for {device}", text)
    return re.sub(r"your authenticator", f"your {device}", text)


def askpass(prompt: str, device: str) -> int:
    """Read the secret from the terminal under the named prompt; refuse a PIN too short to be one."""
    is_pin = "PIN" in prompt
    while True:
        try:
            value = getpass.getpass(name_device(prompt, device))
        except (EOFError, KeyboardInterrupt):
            return 1
        if not is_pin or len(value) >= MIN_PIN:
            print(value)
            return 0
        print(f"a FIDO2 PIN has at least {MIN_PIN} characters; nothing was sent", file=sys.stderr)


HOLD = len("your authenticator")  # bytes kept back while more output may complete the phrase


def relay(streams: dict[int, object], device: str, idle: float = 0.2) -> None:
    """Copy each pipe to its stream with the device named, as the output comes: ssh-keygen's touch
    notice is on stdout, and its overwrite question ends without a newline, so a pending tail is
    flushed after ``idle`` seconds of silence instead of waiting for a line end."""
    pending = {fd: "" for fd in streams}
    while pending:
        ready, _, _ = select.select(list(pending), [], [], idle)
        for fd in ready:
            chunk = os.read(fd, 4096).decode(errors="replace")
            text = pending[fd] + chunk
            if not chunk:
                _write(streams[fd], name_device(text, device))
                del pending[fd]
                continue
            keep = text[-HOLD:] if "\n" not in text[-HOLD:] else ""
            _write(streams[fd], name_device(text[: len(text) - len(keep)], device))
            pending[fd] = keep
        if not ready:
            for fd, text in pending.items():
                _write(streams[fd], name_device(text, device))
                pending[fd] = ""


def _write(stream: object, text: str) -> None:
    if text:
        stream.write(text)  # type: ignore[attr-defined]
        stream.flush()  # type: ignore[attr-defined]


def keygen(out: Path, challenge: Path, attest: Path, key_type: str, options: list[str],
           comment: str | None) -> None:
    """Run ssh-keygen with the challenge, the device named in its prompts and messages."""
    device = device_label()
    if not shutil.which("ssh-keygen"):
        raise KeygenError("ssh-keygen not found")
    with tempfile.TemporaryDirectory(prefix="hwssh-askpass-") as d:
        prog = Path(d) / "askpass"
        prog.write_text(f"#!/bin/sh\nexec {sys.executable} -m hwssh.cli \"$@\"\n")
        prog.chmod(0o700)
        env = {**os.environ, "SSH_ASKPASS": str(prog), "SSH_ASKPASS_REQUIRE": "force",
               ASKPASS_ENV: device}
        argv = ["ssh-keygen", "-t", key_type, "-O", f"challenge={challenge}",
                "-O", f"write-attestation={attest}", *(a for o in options for a in ("-O", o)),
                *(["-C", comment] if comment else []),
                # no passphrase: the file holds only the key handle, useless without the authenticator
                "-N", "", "-f", str(out)]
        print(f"hwssh: making a {key_type} key on {device}", file=sys.stderr)
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdout is not None and proc.stderr is not None
        relay({proc.stdout.fileno(): sys.stdout, proc.stderr.fileno(): sys.stderr}, device)
        if proc.wait() != 0:
            raise KeygenError(f"ssh-keygen failed (exit {proc.returncode})")
