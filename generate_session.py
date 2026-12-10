from __future__ import annotations

import asyncio
import os
from pathlib import Path
from urllib.parse import urlparse

import socks
from dotenv import load_dotenv
from telethon import TelegramClient
from telethon.sessions import StringSession


def _parse_proxy(proxy_url: str):
    raw = proxy_url.strip()
    if not raw:
        return None
    p = urlparse(raw)
    mapping = {
        "socks5": socks.SOCKS5,
        "socks5h": socks.SOCKS5,
        "socks4": socks.SOCKS4,
        "http": socks.HTTP,
        "https": socks.HTTP,
    }
    ptype = mapping.get((p.scheme or "").lower())
    if not ptype or not p.hostname or not p.port:
        return None
    rdns = (p.scheme or "").lower() in ("socks5", "socks5h")
    if p.username:
        return (ptype, p.hostname, p.port, rdns, p.username, p.password or "")
    return (ptype, p.hostname, p.port, rdns)


async def main() -> None:
    load_dotenv(Path(__file__).resolve().parent / ".env")
    api_id_raw = os.getenv("TG_API_ID", "").strip()
    api_hash = os.getenv("TG_API_HASH", "").strip()
    if not api_id_raw.isdigit() or not api_hash:
        api_id_raw = input("Enter TG_API_ID: ").strip()
        api_hash = input("Enter TG_API_HASH: ").strip()

    proxy = _parse_proxy(os.getenv("TELEGRAM_PROXY_URL", ""))
    async with TelegramClient(StringSession(), int(api_id_raw), api_hash, proxy=proxy) as client:
        session_str = client.session.save()
        print("\n" + "=" * 60)
        print("TG_SESSION_STRING (paste into Railway / Server .env):")
        print("=" * 60)
        print(session_str)
        print("=" * 60)
        print("Keep this string private — anyone with it can access this Telegram account.")


if __name__ == "__main__":
    asyncio.run(main())
