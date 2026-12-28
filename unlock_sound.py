"""Short sounds for typing and accepting a master password."""

from __future__ import annotations

import math
import struct
import subprocess
import sys
import tempfile
import threading
import wave
from pathlib import Path

_DIR = Path(tempfile.gettempdir()) / "havelock-sounds"
_LOCK = threading.Lock()


def play_key() -> None:
    """Play a soft click for one typed character."""
    _start(_click_wav)


def play_unlock() -> None:
    """Play a typewriter burst after the master password is accepted."""
    _start(_typewriter_wav)


def play_open() -> None:
    """Play a lock opening when the vault opens."""
    _start(_open_wav)


def play_close() -> None:
    """Play a lock closing when the vault locks or the app closes."""
    _start(_close_wav)


def _start(builder) -> None:
    threading.Thread(target=lambda: _play(builder()), daemon=True).start()


def _play(path: Path) -> None:
    if sys.platform == "darwin":
        subprocess.Popen(["afplay", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    if sys.platform == "win32":
        import winsound

        winsound.PlaySound(str(path), winsound.SND_FILENAME | winsound.SND_ASYNC)
        return
    for player in (["paplay", str(path)], ["aplay", "-q", str(path)]):
        try:
            if subprocess.run(player, check=False, capture_output=True).returncode == 0:
                return
        except OSError:
            continue


def _click_wav() -> Path:
    return _cached("click.wav", _click_samples())


def _typewriter_wav() -> Path:
    return _cached("typewriter.wav", _typewriter_samples())


def _open_wav() -> Path:
    return _cached("lock-open.wav", _open_samples())


def _close_wav() -> Path:
    return _cached("lock-close.wav", _close_samples())


def _cached(name: str, samples: list[float]) -> Path:
    path = _DIR / name
    with _LOCK:
        if not path.exists():
            _DIR.mkdir(parents=True, exist_ok=True)
            _write(path, samples)
    return path


def _write(path: Path, samples: list[float]) -> None:
    with wave.open(str(path), "w") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(44100)
        frames = b"".join(struct.pack("<h", max(-32767, min(32767, int(sample * 32767)))) for sample in samples)
        handle.writeframes(frames)


def _click_samples() -> list[float]:
    rate = 44100
    samples = []
    for index in range(int(rate * 0.035)):
        t = index / rate
        envelope = math.exp(-t * 90)
        noise = math.sin(index * 12.7) * math.sin(index * 0.37)
        samples.append(noise * envelope * 0.18)
    return samples


def _typewriter_samples() -> list[float]:
    rate = 44100
    samples = [0.0] * int(rate * 0.72)
    for start in (0.0, 0.09, 0.16, 0.27, 0.35):
        _strike(samples, rate, start, 0.55)
    _carriage(samples, rate, 0.48)
    return samples


def _strike(samples: list[float], rate: int, start: float, level: float) -> None:
    begin = int(start * rate)
    count = int(0.05 * rate)
    for index in range(count):
        slot = begin + index
        if slot >= len(samples):
            return
        t = index / rate
        envelope = math.exp(-t * 75)
        clack = math.sin(2 * math.pi * 2100 * t) * math.exp(-t * 160)
        body = math.sin(2 * math.pi * 160 * t) * math.exp(-t * 35)
        noise = ((index * 17 + begin) % 100) / 50 - 1
        samples[slot] += (clack * 0.45 + body * 0.3 + noise * 0.22) * envelope * level


def _open_samples() -> list[float]:
    rate = 44100
    samples = [0.0] * int(rate * 0.45)
    _slide(samples, rate, 0.0, 420, 180, 0.28, 0.22)
    _strike(samples, rate, 0.16, 0.7)
    return samples


def _close_samples() -> list[float]:
    rate = 44100
    samples = [0.0] * int(rate * 0.4)
    _strike(samples, rate, 0.0, 0.85)
    _slide(samples, rate, 0.04, 140, 70, 0.22, 0.3)
    return samples


def _slide(samples: list[float], rate: int, start: float, high: float, low: float, duration: float, level: float) -> None:
    begin = int(start * rate)
    count = int(duration * rate)
    for index in range(count):
        slot = begin + index
        if slot >= len(samples):
            return
        t = index / rate
        progress = index / max(count - 1, 1)
        frequency = high + (low - high) * progress
        envelope = math.sin(math.pi * min(progress, 1)) * math.exp(-t * 6)
        samples[slot] += math.sin(2 * math.pi * frequency * t) * envelope * level


def _carriage(samples: list[float], rate: int, start: float) -> None:
    begin = int(start * rate)
    count = int(0.2 * rate)
    for index in range(count):
        slot = begin + index
        if slot >= len(samples):
            return
        t = index / rate
        envelope = math.exp(-t * 14) * (1 - math.exp(-t * 90))
        bell = math.sin(2 * math.pi * 1880 * t) + 0.35 * math.sin(2 * math.pi * 3760 * t)
        samples[slot] += bell * envelope * 0.12
