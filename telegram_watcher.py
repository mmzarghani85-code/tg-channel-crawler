from __future__ import annotations

import asyncio
import hashlib
import html
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import socks
from dotenv import load_dotenv
from telethon import TelegramClient, events, utils
from telethon.errors import FloodWaitError, UserAlreadyParticipantError
from telethon.sessions import StringSession
from telethon.tl.functions.channels import JoinChannelRequest

from watcher_crypto_hunter import CryptoOfferEvaluator, prefilter_crypto_post
from watcher_rdp_claimer import claim_rdp_server, parse_rdp_credentials

BASE_DIR = Path(__file__).resolve().parent
RULES_PATH = BASE_DIR / "channel_rules.json"
DB_PATH = BASE_DIR / "data" / "memory.db"
SESSION_PATH = BASE_DIR / "data" / "watcher"


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _parse_telethon_proxy(proxy_url: str) -> tuple[Any, ...] | None:
    raw = proxy_url.strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        return None

    proxy_type_map = {
        "socks5": socks.SOCKS5,
        "socks5h": socks.SOCKS5,
        "socks4": socks.SOCKS4,
        "http": socks.HTTP,
        "https": socks.HTTP,
    }
    proxy_type = proxy_type_map.get(scheme)
    if proxy_type is None:
        return None

    rdns = scheme in ("socks5h", "socks5")
    if parsed.username:
        return (proxy_type, host, port, rdns, parsed.username, parsed.password or "")
    return (proxy_type, host, port, rdns)


def _parse_target_destination(
    raw_target: str,
    default_chat_id: int | None,
) -> tuple[int | str | None, int | None]:
    cleaned = (raw_target or "").strip()
    if not cleaned or cleaned.lower() == "me":
        return default_chat_id, None

    # Allow referencing an env variable like env:TG_CHANNEL_INTEL
    if cleaned.startswith("env:"):
        env_key = cleaned[4:].strip()
        cleaned = os.getenv(env_key, "").strip()
        if not cleaned:
            return default_chat_id, None

    thread_id: int | None = None
    chat_part = cleaned
    if ":" in cleaned and not cleaned.startswith("@"):
        left, right = cleaned.rsplit(":", 1)
        chat_part = left.strip()
        if right.strip().isdigit():
            thread_id = int(right.strip())

    if chat_part.startswith("@"):
        return chat_part, thread_id
    try:
        return int(chat_part), thread_id
    except ValueError:
        return default_chat_id, None


@dataclass
class ChannelRule:
    rule_id: str
    enabled: bool
    channel: str | int
    description: str
    action: str
    any_keywords: list[str] = field(default_factory=list)
    all_keywords: list[str] = field(default_factory=list)
    exclude_keywords: list[str] = field(default_factory=list)
    regex_pattern: re.Pattern[str] | None = None
    min_length: int = 0
    params: dict[str, Any] = field(default_factory=dict)

    def matches(self, text: str) -> tuple[bool, list[str]]:
        if not self.enabled or not text.strip():
            return False, []

        if self.min_length > 0 and len(text.strip()) < self.min_length:
            return False, []

        lowered = text.lower()

        for ex in self.exclude_keywords:
            if ex and ex.lower() in lowered:
                return False, []

        if self.all_keywords:
            if not all(kw.lower() in lowered for kw in self.all_keywords if kw):
                return False, []

        if self.any_keywords:
            if not any(kw.lower() in lowered for kw in self.any_keywords if kw):
                return False, []

        regex_hits: list[str] = []
        if self.regex_pattern is not None:
            found = self.regex_pattern.findall(text)
            if not found:
                return False, []
            regex_hits = [item if isinstance(item, str) else " ".join(item) for item in found]

        return True, regex_hits


class WatcherEventStore:
    """SQLite store for deduplication and audit logging of triggered channel rules."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS watcher_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedup_hash TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    channel_ref TEXT NOT NULL,
                    message_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_watcher_rule_time
                ON watcher_events(rule_id, created_at);
                """
            )

    def record_if_new(
        self,
        dedup_key: str,
        rule_id: str,
        channel_ref: str,
        message_id: int,
        action: str,
        payload: dict[str, Any],
    ) -> bool:
        digest = hashlib.sha256(dedup_key.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO watcher_events (
                    dedup_hash, rule_id, channel_ref, message_id, action, payload_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    rule_id,
                    channel_ref,
                    message_id,
                    action,
                    json.dumps(payload, ensure_ascii=False),
                    _now_str(),
                ),
            )
            return cur.rowcount > 0


class BotNotifier:
    """Sends fast HTML notifications via the existing Telegram Bot API token."""

    def __init__(self, bot_token: str, proxy_url: str, default_chat_id: int | None) -> None:
        self._bot_token = bot_token
        self._default_chat_id = default_chat_id
        clean_proxy = proxy_url.replace("socks5h://", "socks5://").strip() or None
        self._client = httpx.AsyncClient(
            timeout=12.0,
            proxy=clean_proxy,
        )

    async def send_html(self, text: str, target: str = "me") -> bool:
        if not self._bot_token:
            print(f"[WATCHER ALERT] (No BOT_TOKEN)\n{text}", flush=True)
            return False

        chat_id, thread_id = _parse_target_destination(target, self._default_chat_id)
        if chat_id is None:
            print("[WATCHER ALERT] No destination chat_id configured.", flush=True)
            return False

        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if thread_id is not None:
            payload["message_thread_id"] = thread_id

        url = f"https://api.telegram.org/bot{self._bot_token}/sendMessage"
        try:
            resp = await self._client.post(url, json=payload)
            if resp.status_code != 200:
                print(f"[BOT NOTIFY ERROR] HTTP {resp.status_code}: {resp.text[:250]}", flush=True)
                return False
            return True
        except Exception as exc:
            print(f"[BOT NOTIFY ERROR] {exc}", flush=True)
            return False

    async def close(self) -> None:
        await self._client.aclose()


class DynamicRuleManager:
    """Loads channel_rules.json, auto-joins public channels if enabled, and hot-reloads on edit."""

    def __init__(self, rules_path: Path = RULES_PATH) -> None:
        self._rules_path = rules_path
        self._last_mtime: float = -1.0
        self._global_settings: dict[str, Any] = {}
        self._rules: list[ChannelRule] = []
        self._peer_rules: dict[int, list[ChannelRule]] = {}
        self._wildcard_rules: list[ChannelRule] = []
        self._joined_cache: set[str] = set()

    @property
    def global_settings(self) -> dict[str, Any]:
        return self._global_settings

    def _parse_rules_file(self) -> tuple[dict[str, Any], list[ChannelRule]]:
        if not self._rules_path.exists():
            raise FileNotFoundError(f"Rules file not found: {self._rules_path}")

        raw_data = json.loads(self._rules_path.read_text(encoding="utf-8"))
        global_cfg = dict(raw_data.get("settings") or {})
        parsed_rules: list[ChannelRule] = []

        for idx, item in enumerate(raw_data.get("rules", []), start=1):
            flt = item.get("filter") or {}
            regex_raw = (flt.get("regex") or "").strip()
            compiled_regex = re.compile(regex_raw, re.IGNORECASE) if regex_raw else None

            parsed_rules.append(
                ChannelRule(
                    rule_id=str(item.get("id") or f"rule_{idx}"),
                    enabled=bool(item.get("enabled", True)),
                    channel=item.get("channel", ""),
                    description=str(item.get("description") or ""),
                    action=str(item.get("action") or "keyword_forward"),
                    any_keywords=[str(x) for x in flt.get("any_keywords", [])],
                    all_keywords=[str(x) for x in flt.get("all_keywords", [])],
                    exclude_keywords=[str(x) for x in flt.get("exclude_keywords", [])],
                    regex_pattern=compiled_regex,
                    min_length=int(flt.get("min_length") or 0),
                    params=dict(item.get("params") or {}),
                )
            )
        return global_cfg, parsed_rules

    async def _ensure_joined_if_public(
        self,
        client: TelegramClient,
        entity: Any,
        channel_ref: str,
        delay_seconds: int,
    ) -> None:
        if channel_ref in self._joined_cache:
            return
        if not channel_ref.startswith("@"):
            self._joined_cache.add(channel_ref)
            return
        if not getattr(entity, "left", False):
            self._joined_cache.add(channel_ref)
            return

        try:
            await client(JoinChannelRequest(entity))
            self._joined_cache.add(channel_ref)
            print(f"[AUTO-JOIN] Joined public channel {channel_ref}", flush=True)
            jitter = random.uniform(max(5, delay_seconds - 2), delay_seconds + 4)
            await asyncio.sleep(jitter)
        except UserAlreadyParticipantError:
            self._joined_cache.add(channel_ref)
        except FloodWaitError as fw:
            print(f"[AUTO-JOIN] FloodWait {fw.seconds}s while joining {channel_ref}", flush=True)
        except Exception as exc:
            print(f"[AUTO-JOIN] Could not join {channel_ref}: {exc}", flush=True)

    async def sync(self, client: TelegramClient) -> None:
        try:
            current_mtime = self._rules_path.stat().st_mtime
        except FileNotFoundError:
            return

        if current_mtime == self._last_mtime:
            return

        global_cfg, rules = self._parse_rules_file()
        auto_join = bool(global_cfg.get("auto_join_public_channels", True))
        join_delay = int(global_cfg.get("join_delay_seconds", 14))

        peer_map: dict[int, list[ChannelRule]] = {}
        wildcards: list[ChannelRule] = []

        for rule in rules:
            if not rule.enabled:
                continue
            raw_chan = str(rule.channel).strip()
            if raw_chan == "*":
                wildcards.append(rule)
                continue
            try:
                entity = await client.get_entity(rule.channel)
                if auto_join:
                    await self._ensure_joined_if_public(client, entity, raw_chan, join_delay)
                peer_id = utils.get_peer_id(entity)
                peer_map.setdefault(peer_id, []).append(rule)
            except Exception as exc:
                print(
                    f"[RULES WARNING] Could not resolve channel '{rule.channel}' "
                    f"for rule '{rule.rule_id}': {exc}",
                    flush=True,
                )

        self._global_settings = global_cfg
        self._rules = rules
        self._peer_rules = peer_map
        self._wildcard_rules = wildcards
        self._last_mtime = current_mtime
        active_count = sum(1 for r in rules if r.enabled)
        print(
            f"[RULES LOADED] {active_count} active rules across "
            f"{len(peer_map)} resolved channels (+{len(wildcards)} wildcard).",
            flush=True,
        )

    def get_rules_for_peer(self, peer_id: int) -> list[ChannelRule]:
        matched = list(self._peer_rules.get(peer_id, []))
        if self._wildcard_rules:
            matched.extend(self._wildcard_rules)
        return matched


async def _run_local_script_hook(
    script_rel_path: str,
    event_payload: dict[str, Any],
) -> tuple[bool, str]:
    target_path = (BASE_DIR / script_rel_path).resolve()
    scripts_root = (BASE_DIR / "scripts").resolve()
    if scripts_root not in target_path.parents or not target_path.is_file():
        return False, f"Blocked or missing script path (must live inside scripts/): {script_rel_path}"

    def _exec() -> tuple[bool, str]:
        proc = subprocess.run(
            [sys.executable, str(target_path)],
            input=json.dumps(event_payload, ensure_ascii=False),
            text=True,
            capture_output=True,
            timeout=30,
            cwd=str(BASE_DIR),
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, out[:600]

    return await asyncio.to_thread(_exec)


def _build_post_link(channel_ref: str, message_id: int) -> str:
    if channel_ref.startswith("@"):
        return f"https://t.me/{channel_ref[1:]}/{message_id}"
    if channel_ref.startswith("-100"):
        return f"https://t.me/c/{channel_ref[4:]}/{message_id}"
    return ""


async def execute_rule_action(
    rule: ChannelRule,
    global_settings: dict[str, Any],
    channel_title: str,
    channel_ref: str,
    message_id: int,
    text: str,
    reply_context: str,
    regex_hits: list[str],
    store: WatcherEventStore,
    notifier: BotNotifier,
    crypto_evaluator: CryptoOfferEvaluator,
) -> None:
    target = str(rule.params.get("target") or "me")
    post_link = _build_post_link(channel_ref, message_id)
    link_footer = f'\n🔗 <a href="{html.escape(post_link)}">مشاهده پست اصلی در تلگرام</a>' if post_link else ""

    # --- TASK 1: VPS / RDP Drop Hunter + Server-Side Auto Password Claim ---
    if rule.action in ("rdp_auto_claim", "rdp_drop_alert"):
        creds = parse_rdp_credentials(text)
        if not creds:
            return

        auto_claim = bool(rule.params.get("auto_claim_password", True))
        try_smb = bool(rule.params.get("try_smb_first", True))
        try_rdp = bool(rule.params.get("try_rdp_headless", True))
        verify_after = bool(rule.params.get("verify_after_change", True))

        for idx, cred in enumerate(creds, start=1):
            dedup_key = f"rdp:{cred.address}:{cred.username}:{cred.password}"
            if not store.record_if_new(
                dedup_key,
                rule.rule_id,
                channel_ref,
                message_id,
                rule.action,
                cred.to_dict(),
            ):
                continue

            outcome = await claim_rdp_server(
                cred,
                auto_claim=auto_claim,
                try_smb_first=try_smb,
                try_rdp_headless=try_rdp,
                verify_after=verify_after,
            )

            host_line = f"\n• هاست: <code>{html.escape(cred.hostname)}</code>" if cred.hostname else ""
            if outcome.changed:
                msg = (
                    "🏆 <b>سرور VPS شکار و رمز تغییر داده شد!</b>\n"
                    f"📡 چنل: <b>{html.escape(channel_title)}</b> (<code>{html.escape(channel_ref)}</code>)\n"
                    "──────────────────\n"
                    f"• آی‌پی و پورت: <code>{html.escape(cred.address)}</code>{host_line}\n"
                    f"• نام کاربری: <code>{html.escape(cred.username)}</code>\n"
                    f"• 🔑 <b>رمز جدید شما:</b> <code>{html.escape(outcome.new_password)}</code>\n"
                    f"• روش تغییر: <code>{html.escape(outcome.method)}</code>\n"
                    f"• رمز قبلی پست: <code>{html.escape(cred.password)}</code>"
                    f"{link_footer}"
                )
            else:
                status_note = (
                    f"⚠️ تغییر خودکار ناموفق: <i>{html.escape(outcome.detail)}</i>"
                    if outcome.attempted
                    else "ℹ️ تغییر خودکار غیرفعال است"
                )
                msg = (
                    f"⚡ <b>دراپ جدید VPS / RDP (#{idx})</b>\n"
                    f"📡 چنل: <b>{html.escape(channel_title)}</b> (<code>{html.escape(channel_ref)}</code>)\n"
                    "──────────────────\n"
                    f"• آی‌پی و پورت: <code>{html.escape(cred.address)}</code>{host_line}\n"
                    f"• نام کاربری: <code>{html.escape(cred.username)}</code>\n"
                    f"• رمز عبور: <code>{html.escape(cred.password)}</code>\n"
                    f"{status_note}"
                    f"{link_footer}"
                )

            await notifier.send_html(msg, target=target)
            print(
                f"[ACTION:RDP] {cred.address} | changed={outcome.changed} | {outcome.detail}",
                flush=True,
            )
        return

    # Deduplicate non-RDP messages by rule + channel + message_id
    dedup_key = f"{rule.rule_id}:{channel_ref}:{message_id}"
    base_payload = {
        "rule_id": rule.rule_id,
        "channel_title": channel_title,
        "channel_ref": channel_ref,
        "message_id": message_id,
        "regex_hits": regex_hits,
        "text": text,
        "timestamp": _now_str(),
    }
    if not store.record_if_new(dedup_key, rule.rule_id, channel_ref, message_id, rule.action, base_payload):
        return

    # --- TASK 2: High-Volume Foreign Crypto Offer / Airdrop Hunter ---
    if rule.action == "crypto_offer_eval":
        has_foreign_kyc = bool(
            rule.params.get("has_foreign_kyc", global_settings.get("has_foreign_kyc", False))
        )
        min_score = int(
            rule.params.get("min_score", global_settings.get("default_min_offer_score", 7))
        )
        extra_blocked = list(rule.params.get("extra_blocked_platforms") or [])
        include_reply = bool(rule.params.get("include_reply_context", True))

        passed_pre, pre_reason = prefilter_crypto_post(
            text=text,
            has_foreign_kyc=has_foreign_kyc,
            extra_blocked_platforms=extra_blocked,
            min_length=max(20, rule.min_length),
        )
        if not passed_pre:
            print(f"[CRYPTO PREFILTER SKIP] msg#{message_id}: {pre_reason}", flush=True)
            return

        evaluation = await crypto_evaluator.evaluate_post(
            text=text,
            reply_context=reply_context if include_reply else "",
            has_foreign_kyc=has_foreign_kyc,
            min_score=min_score,
        )
        if not evaluation.is_valid_opportunity:
            print(
                f"[CRYPTO AI SKIP] msg#{message_id} score={evaluation.profit_score}: {evaluation.reject_reason}",
                flush=True,
            )
            return

        steps_text = "\n".join(
            f"  {i}. {html.escape(step)}" for i, step in enumerate(evaluation.steps_fa, start=1)
        )
        links_text = ""
        if evaluation.links:
            formatted_links = "\n".join(
                f'  • <a href="{html.escape(u)}">{html.escape(u[:65])}</a>'
                for u in evaluation.links[:4]
            )
            links_text = f"\n🔗 <b>لینک‌های ایونت:</b>\n{formatted_links}"

        card = (
            f"💰 <b>فرصت سودآور کریپتو (امتیاز {evaluation.profit_score}/10)</b>\n"
            f"📡 چنل: <b>{html.escape(channel_title)}</b> (<code>{html.escape(channel_ref)}</code>)\n"
            "──────────────────\n"
            f"🎯 <b>عنوان:</b> {html.escape(evaluation.title)}\n"
            f"🏦 <b>پلتفرم:</b> <code>{html.escape(evaluation.platform)}</code>\n"
            f"💵 <b>پاداش تخمینی:</b> {html.escape(evaluation.reward_estimate)}\n"
            f"🇮🇷 <b>وضعیت ایران:</b> {html.escape(evaluation.iran_notes)}\n"
            f"📋 <b>شرایط/هزینه:</b> {html.escape(evaluation.requirement_summary)}\n"
            f"🛠 <b>مراحل انجام:</b>\n{steps_text}"
            f"{links_text}"
            f"{link_footer}"
        )
        await notifier.send_html(card, target=target)
        print(
            f"[ACTION:CRYPTO] Alerted valid offer '{evaluation.title}' (score={evaluation.profit_score}/10).",
            flush=True,
        )
        return

    if rule.action == "save_sqlite":
        print(f"[ACTION:SQLITE] Archived msg #{message_id} from {channel_ref} (rule={rule.rule_id}).", flush=True)
        return

    if rule.action == "run_local_script":
        script_path = str(rule.params.get("script_path") or "")
        ok, output = await _run_local_script_hook(script_path, base_payload)
        print(f"[ACTION:SCRIPT] rule={rule.rule_id} ok={ok} out={output}", flush=True)
        if rule.params.get("notify_after"):
            status_badge = "✅ موفق" if ok else "❌ خطا"
            msg = (
                f"⚙️ <b>اجرای اسکریپت چنل ({status_badge})</b>\n"
                f"• قانون: <code>{html.escape(rule.rule_id)}</code>\n"
                f"• چنل: <b>{html.escape(channel_title)}</b>\n"
                f"• خروجی: <code>{html.escape(output or 'بدون خروجی')}</code>"
                f"{link_footer}"
            )
            await notifier.send_html(msg, target=target)
        return

    # Default: keyword_forward
    tag = str(rule.params.get("tag") or f"📌 {rule.rule_id}")
    hits_block = ""
    if regex_hits:
        joined = ", ".join(regex_hits[:8])
        hits_block = f"\n🔎 موارد استخراج‌شده: <code>{html.escape(joined)}</code>"

    preview = html.escape(text[:2800])
    card = (
        f"<b>{html.escape(tag)}</b>\n"
        f"📡 چنل: <b>{html.escape(channel_title)}</b> (<code>{html.escape(channel_ref)}</code>)"
        f"{hits_block}\n"
        "──────────────────\n"
        f"{preview}"
        f"{link_footer}"
    )
    await notifier.send_html(card, target=target)
    print(f"[ACTION:FORWARD] Forwarded msg #{message_id} from {channel_ref} (rule={rule.rule_id}).", flush=True)


async def run_watcher() -> None:
    load_dotenv(BASE_DIR / ".env")

    api_id_raw = os.getenv("TG_API_ID", "").strip()
    api_hash = os.getenv("TG_API_HASH", "").strip()
    if not api_id_raw.isdigit() or not api_hash:
        raise RuntimeError(
            "TG_API_ID و TG_API_HASH در فایل .env تنظیم نشده‌اند. "
            "آن‌ها را از my.telegram.org بگیرید و در .env قرار دهید."
        )

    api_id = int(api_id_raw)
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    owner_id_raw = os.getenv("ALLOWED_TELEGRAM_USER_ID", "").strip()
    default_chat_id = int(owner_id_raw) if owner_id_raw.lstrip("-").isdigit() else None
    proxy_url = os.getenv("TELEGRAM_PROXY_URL", "").strip()
    telethon_proxy = _parse_telethon_proxy(proxy_url)
    session_string = os.getenv("TG_SESSION_STRING", "").strip()

    SESSION_PATH.parent.mkdir(parents=True, exist_ok=True)
    session_obj: Any = StringSession(session_string) if session_string else str(SESSION_PATH)

    store = WatcherEventStore(DB_PATH)
    notifier = BotNotifier(bot_token=bot_token, proxy_url=proxy_url, default_chat_id=default_chat_id)
    rule_manager = DynamicRuleManager(RULES_PATH)
    crypto_evaluator = CryptoOfferEvaluator()

    client = TelegramClient(
        session_obj,
        api_id,
        api_hash,
        proxy=telethon_proxy,
        connection_retries=15,
        retry_delay=3,
    )

    @client.on(events.NewMessage())
    async def on_new_message(event: events.NewMessage.Event) -> None:
        await rule_manager.sync(client)
        chat_id = event.chat_id
        if chat_id is None:
            return

        matching_rules = rule_manager.get_rules_for_peer(chat_id)
        if not matching_rules:
            return

        text = event.raw_text or ""
        if not text.strip():
            return

        reply_context = ""
        if event.is_reply:
            try:
                reply_msg = await event.get_reply_message()
                if reply_msg and getattr(reply_msg, "raw_text", None):
                    reply_context = reply_msg.raw_text or ""
            except Exception:
                reply_context = ""

        chat = await event.get_chat()
        channel_title = getattr(chat, "title", None) or getattr(chat, "username", None) or str(chat_id)
        username = getattr(chat, "username", None)
        channel_ref = f"@{username}" if username else str(chat_id)

        for rule in matching_rules:
            matched, regex_hits = rule.matches(text)
            if not matched:
                continue
            try:
                await execute_rule_action(
                    rule=rule,
                    global_settings=rule_manager.global_settings,
                    channel_title=str(channel_title),
                    channel_ref=channel_ref,
                    message_id=event.id,
                    text=text,
                    reply_context=reply_context,
                    regex_hits=regex_hits,
                    store=store,
                    notifier=notifier,
                    crypto_evaluator=crypto_evaluator,
                )
            except Exception as exc:
                print(f"[RULE ERROR] rule={rule.rule_id} error={exc}", flush=True)

    print("Starting 24/7 Server-Side Telethon Channel Watcher...", flush=True)
    try:
        await client.start()
        me = await client.get_me()
        print(
            f"[CONNECTED] Logged in as: {getattr(me, 'first_name', '')} (@{getattr(me, 'username', 'none')})",
            flush=True,
        )
        await rule_manager.sync(client)
        await client.run_until_disconnected()
    finally:
        await notifier.close()


if __name__ == "__main__":
    asyncio.run(run_watcher())
