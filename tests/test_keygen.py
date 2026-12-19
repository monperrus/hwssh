"""hwssh keygen: the one plugged authenticator is named in ssh-keygen's PIN prompt and touch notice."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from synth import enroll, make_vendor

from hwssh import _keygen
from hwssh.cli import main

DEVICE = "YubiKey 5C NFC (serial 20154023)"


def test_ssh_keygen_words_name_the_device() -> None:
    assert _keygen.name_device("Enter PIN for authenticator: ", DEVICE) == f"Enter PIN for {DEVICE}: "
    assert _keygen.name_device("You may need to touch your authenticator to authorize key generation.\n",
                               DEVICE) == f"You may need to touch your {DEVICE} to authorize key generation.\n"
    assert _keygen.name_device("Your identification has been saved\n", DEVICE) == \
        "Your identification has been saved\n"


def test_askpass_refuses_a_pin_too_short_to_spend_no_attempt(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    answers = iter(["12", "123456"])
    prompts: list[str] = []
    monkeypatch.setattr(_keygen.getpass, "getpass", lambda p: (prompts.append(p), next(answers))[1])
    assert _keygen.askpass("Enter PIN for authenticator: ", DEVICE) == 0
    out, err = capsys.readouterr()
    assert out == "123456\n"
    assert "nothing was sent" in err
    assert prompts == [f"Enter PIN for {DEVICE}: "] * 2


def test_askpass_passes_other_prompts_through(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(_keygen.getpass, "getpass", lambda p: "")
    assert _keygen.askpass("Enter passphrase (empty for no passphrase): ", DEVICE) == 0
    assert capsys.readouterr().out == "\n"


@pytest.mark.parametrize("devices", [[], ["Yubico YubiKey OTP+FIDO+CCID"] * 2])
def test_none_or_several_authenticators_are_refused(monkeypatch, devices: list[str]) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(_keygen, "fido_devices", lambda: devices)
    with pytest.raises(_keygen.KeygenError, match="exactly one FIDO authenticator"):
        _keygen.device_label()


def test_the_label_comes_from_ykman_else_the_hid_product(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(_keygen, "fido_devices", lambda: ["Yubico YubiKey OTP+FIDO+CCID"])
    monkeypatch.setenv("PATH", str(tmp_path))
    assert _keygen.device_label() == "Yubico YubiKey OTP+FIDO+CCID"  # no ykman
    ykman = tmp_path / "ykman"
    ykman.write_text("#!/bin/sh\necho 'YubiKey 5C NFC (5.4.3) [OTP+FIDO+CCID] Serial: 20154023'\n")
    ykman.chmod(0o755)
    assert _keygen.device_label() == DEVICE


@pytest.mark.skipif(shutil.which("setsid") is None, reason="needs setsid")
def test_keygen_end_to_end_with_a_fake_ssh_keygen(monkeypatch, tmp_path: Path, capfd) -> None:  # type: ignore[no-untyped-def]
    """The fake ssh-keygen asks the PIN through $SSH_ASKPASS, as OpenSSH does with
    SSH_ASKPASS_REQUIRE=force, then writes a synthetic attested key; hwssh verifies it."""
    v = make_vendor()
    e = enroll(v)
    roots = tmp_path / "roots.pem"
    roots.write_bytes(v.root.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "synth.pub").write_text(e.pubkey)
    (tmp_path / "synth.attest").write_bytes(e.attestation)
    chal = tmp_path / "issued.chal"
    chal.write_bytes(e.challenge)
    (tmp_path / "pin").write_text("123456\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "ssh-keygen"
    fake.write_text(f"""#!/bin/sh
[ "$SSH_ASKPASS_REQUIRE" = force ] || exit 9
echo "You may need to touch your authenticator to authorize key generation."
echo "ssh-keygen: a note on stderr about the authenticator" >&2
pin=$(setsid -w "$SSH_ASKPASS" "Enter PIN for authenticator: " < {tmp_path}/pin) || exit 8
printf '%s\\n' "$pin" > {tmp_path}/pin-seen
printf '%s\\n' "$@" > {tmp_path}/argv
while [ $# -gt 1 ]; do [ "$1" = -f ] && out=$2; shift; done
cp {tmp_path}/synth.pub "$out.pub"
for o in $(cat {tmp_path}/argv); do case $o in write-attestation=*) cp {tmp_path}/synth.attest "${{o#write-attestation=}}";; esac; done
echo "Your identification has been saved in $out"
""")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(_keygen, "device_label", lambda: DEVICE)
    out = tmp_path / "martin-sudo-yk"
    rc = main(["keygen", "--roots", str(roots), "--challenge", str(chal), "-O", "resident",
               "-O", "user=martin-sudo", "-C", "martin-sudo-yk", "--json", str(out)])
    captured = capfd.readouterr()
    assert rc == 0, captured.err
    assert f"You may need to touch your {DEVICE} to authorize key generation." in captured.out.splitlines()
    assert f"Enter PIN for {DEVICE}" in captured.err  # the askpass prompt, from the real askpass path
    assert (tmp_path / "pin-seen").read_text() == "123456\n"
    assert (tmp_path / "argv").read_text().splitlines() == [
        "-t", "ed25519-sk", "-O", f"challenge={chal}", "-O", f"write-attestation={out}.attest",
        "-O", "resident", "-O", "user=martin-sudo", "-C", "martin-sudo-yk", "-N", "", "-f", str(out)]
    record = json.loads(captured.out.splitlines()[-1])
    assert record["pub"] == f"{out}.pub" and record["challenge"] == str(chal)
    assert sys.executable  # the askpass shim runs this interpreter


def test_relay_names_the_device_across_chunks_and_flushes_an_unended_prompt(capfd) -> None:  # type: ignore[no-untyped-def]
    r1, w1 = os.pipe()
    pid = os.fork()
    if pid == 0:  # child: the phrase split over two writes, then a question with no newline
        os.close(r1)
        os.write(w1, b"touch your authen")
        os.write(w1, b"ticator now\nOverwrite (y/n)? ")
        import time
        time.sleep(0.6)  # the question must reach the user before the answer is due
        os._exit(0)
    os.close(w1)
    import threading
    seen: list[str] = []

    def watch() -> None:
        import time
        time.sleep(0.45)
        seen.append(capfd.readouterr().out)
    t = threading.Thread(target=watch)
    t.start()
    _keygen.relay({r1: sys.stdout}, DEVICE, idle=0.1)
    t.join()
    os.waitpid(pid, 0)
    assert seen[0] == f"touch your {DEVICE} now\nOverwrite (y/n)? "
