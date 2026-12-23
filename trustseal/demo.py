"""Demo mode: clearly fictional sample documents plus pre-registered records.

  TRUSTSEAL_DATA_DIR=data-demo python -m trustseal.demo     # write samples + seed
  TRUSTSEAL_DEMO=1 uvicorn trustseal.api:create_app --factory   # seed on start-up

Every sample says "SAMPLE - FICTIONAL" on its face. They exist so a judge or
visitor can try every verdict in one click without any setup.
"""
from __future__ import annotations

import hashlib
import os
import time
from html import escape
from pathlib import Path
from typing import Dict, List, Tuple

from .signing import Signer
from .store import Store

ISSUER = "Demo Campus (fictional)"


def _svg(title: str, lines: List[str], accent: str) -> bytes:
    body = "\n".join(
        f'  <text x="400" y="{230 + i * 44}" text-anchor="middle" font-size="24" fill="#14202e">{escape(t)}</text>'
        for i, t in enumerate(lines)
    )
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="800" height="520" viewBox="0 0 800 520" font-family="Georgia, serif">
  <rect width="800" height="520" fill="#fffdf7"/>
  <rect x="16" y="16" width="768" height="488" fill="none" stroke="{accent}" stroke-width="6"/>
  <text x="400" y="110" text-anchor="middle" font-size="40" font-weight="bold" fill="{accent}">{escape(title)}</text>
  <line x1="200" y1="135" x2="600" y2="135" stroke="{accent}" stroke-width="2"/>
{body}
  <text x="400" y="470" text-anchor="middle" font-size="16" fill="#8a1c12">SAMPLE - FICTIONAL - NOT A REAL DOCUMENT</text>
</svg>
"""
    return svg.encode()


def sample_files() -> Dict[str, bytes]:
    genuine_lines = ["Awarded to Sample Student", "Introduction to Cybersecurity", "Grade: B+", "Serial: TS-DEMO-0001", f"Issued by {ISSUER}"]
    tampered_lines = [l.replace("B+", "A+") for l in genuine_lines]
    return {
        "certificate-genuine.svg": _svg("Certificate of Completion", genuine_lines, "#1f5fd6"),
        "certificate-tampered.svg": _svg("Certificate of Completion", tampered_lines, "#1f5fd6"),
        "scholarship-letter-revoked.svg": _svg("Scholarship Award Letter", ["Awarded to Sample Student", "Amount: 500 (demo currency)", "Serial: TS-DEMO-0002", f"Issued by {ISSUER}"], "#14683d"),
        "library-card-expired.svg": _svg("Library Membership", ["Member: Sample Student", "Valid through 2025", "Serial: TS-DEMO-0003", f"Issued by {ISSUER}"], "#8a5a00"),
        "job-offer-unregistered.svg": _svg("Internship Offer", ["Pay a 5000 processing fee", "to confirm your place today", "Serial: TS-DEMO-9999", "Issued by Fast Hire Ltd"], "#a92518"),
    }


def ensure_samples(directory: Path) -> None:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        for name, data in sample_files().items():
            path = directory / name
            if not path.exists() or path.read_bytes() != data:
                path.write_bytes(data)
    except PermissionError:
        pass  # read-only container: the samples are committed to the repo anyway


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seed(store: Store) -> bool:
    """Register the demo records once. Returns False if the store already has data."""
    if store.state["docs"]:
        return False
    files = sample_files()
    now = int(time.time())
    plan: List[Tuple[str, str, str, int | None]] = [
        ("certificate-genuine.svg", "Certificate of Completion", "Certificate", None),
        ("scholarship-letter-revoked.svg", "Scholarship Award Letter", "Letter", None),
        ("library-card-expired.svg", "Library Membership", "Membership", now - 30 * 86400),
    ]
    for name, title, kind, expires in plan:
        store.issue(_h(files[name]), ISSUER, title, kind, expires)
    store.seal()
    store.revoke(_h(files["scholarship-letter-revoked.svg"]))
    for _ in range(2):  # the fake job offer has been reported by students
        store.report(_h(files["job-offer-unregistered.svg"]), "scam")
    return True


def main() -> int:
    web = Path(__file__).resolve().parent.parent / "web" / "samples"
    ensure_samples(web)
    data_dir = Path(os.getenv("TRUSTSEAL_DATA_DIR", "data"))
    store = Store(data_dir, Signer(data_dir))
    seeded = seed(store)
    print(f"samples written to {web}")
    print("demo records seeded" if seeded else "store already has data; nothing seeded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
