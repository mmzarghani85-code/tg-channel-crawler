from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

from openai import AsyncOpenAI

# Fast zero-token pre-filters for high-volume Bengali/English earning channels
_PROOF_AND_NOISE_PATTERNS = [
    re.compile(r"\b(kop done|kopp done|proof dite|waithraw korci|withdraw done|scnshort)\b", re.I),
    re.compile(r"\b\d+\s*(din|day)s?\s*e\s*profits?\b", re.I),
    re.compile(r"\b(received|distribute|distribution)\b.*?\b(check your wallet|check now)\b", re.I | re.S),
    re.compile(r"\b(fomc|fed interest rate|bitcoin etf|net inflow|cold wallet security)\b", re.I),
    re.compile(r"\bcheck your acc\b.*\beligible\b", re.I | re.S),
    re.compile(r"^(fast|kopp|gold|boom)\W*$", re.I),
]

_DEFAULT_KYC_EXCHANGES = [
    "binance",
    "bybit",
    "bitget",
    "gate.io",
    "gate.com",
    "coinbase",
    "kraken",
    "okx",
    "upbit",
    "bithumb",
]

_URL_RE = re.compile(r"""https?://[^\s)\]>\"'`]+""")


@dataclass
class OfferEvaluation:
    is_valid_opportunity: bool
    iran_accessible: bool
    is_scam_or_deposit_trap: bool
    profit_score: int
    title: str
    platform: str
    reward_estimate: str
    requirement_summary: str
    iran_notes: str
    steps_fa: list[str]
    links: list[str]
    reject_reason: str = ""


def extract_urls(text: str) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for raw in _URL_RE.findall(text):
        clean = raw.rstrip(".,;:!?")
        if clean and clean not in seen:
            seen.add(clean)
            urls.append(clean)
    return urls


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if not match:
            return {}
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}


def prefilter_crypto_post(
    text: str,
    has_foreign_kyc: bool = False,
    extra_blocked_platforms: list[str] | None = None,
    min_length: int = 25,
) -> tuple[bool, str]:
    """
    Fast, zero-cost filter before calling LLM.
    Returns (passed, reject_reason).
    """
    cleaned = text.strip()
    if len(cleaned) < min_length:
        return False, "پیام کوتاه یا فاقد جزئیات ایونت"

    lowered = cleaned.lower()

    urls = extract_urls(cleaned)
    has_action_word = any(
        w in lowered
        for w in (
            "airdrop",
            "giveaway",
            "fcfs",
            "reward",
            "voucher",
            "claim",
            "bonus",
            "pre-launch",
            "prelaunch",
            "waitlist",
            "testnet",
            "funded",
            "usdt",
            "usdc",
            "wallet",
            "offer",
            "event",
        )
    )
    if not urls and not has_action_word:
        return False, "بدون لینک یا کلمه کلیدی ایونت"

    for pat in _PROOF_AND_NOISE_PATTERNS:
        if pat.search(cleaned):
            return False, "پست اثبات برداشت کاربر یا خبر عمومی بازار"

    blocked: list[str] = []
    if not has_foreign_kyc:
        blocked.extend(_DEFAULT_KYC_EXCHANGES)
    if extra_blocked_platforms:
        blocked.extend(x.lower().strip() for x in extra_blocked_platforms if x.strip())

    for platform in blocked:
        if platform in lowered:
            return False, f"پلتفرم نیازمند KYC غیرایرانی ({platform})"

    return True, ""


class CryptoOfferEvaluator:
    """Evaluates multilingual (English/Bengali) crypto offers for Iran accessibility & ROI."""

    def __init__(self) -> None:
        api_key = os.getenv("LLM_API_KEY", "").strip()
        base_url = os.getenv("LLM_BASE_URL", "").strip()
        self._model = os.getenv("LLM_MODEL", "").strip()
        self._client: AsyncOpenAI | None = None
        if api_key and base_url and self._model:
            self._client = AsyncOpenAI(
                api_key=api_key,
                base_url=base_url,
                timeout=35.0,
            )

    @property
    def is_configured(self) -> bool:
        return self._client is not None

    async def evaluate_post(
        self,
        text: str,
        reply_context: str = "",
        has_foreign_kyc: bool = False,
        min_score: int = 7,
    ) -> OfferEvaluation:
        urls = extract_urls(f"{text}\n{reply_context}")
        if self._client is None:
            return OfferEvaluation(
                is_valid_opportunity=False,
                iran_accessible=False,
                is_scam_or_deposit_trap=False,
                profit_score=0,
                title="",
                platform="",
                reward_estimate="",
                requirement_summary="",
                iran_notes="",
                steps_fa=[],
                links=urls,
                reject_reason="LLM_API_KEY / LLM_BASE_URL / LLM_MODEL در .env تنظیم نشده است",
            )

        kyc_status_note = (
            "The user HAS foreign KYC verification, so centralized exchanges (Bybit, Bitget, Gate, OKX) ARE accessible, except Binance if IP-blocked."
            if has_foreign_kyc
            else (
                "The user is in IRAN WITHOUT foreign KYC. Any offer requiring KYC/ID verification "
                "on centralized exchanges (Binance, Bybit, Bitget, Gate.io, OKX, KuCoin, Coinbase, Kraken) "
                "MUST be marked iran_accessible=false. Web3/DeFi wallets (BSC, Solana, EVM), email "
                "pre-launches, testnets, and social/Galxe/Zealy/Twitter giveaways ARE iran_accessible=true."
            )
        )

        system_prompt = "\n".join(
            [
                "You are a strict, realistic crypto airdrop and exchange-offer analyst.",
                "The input comes from international Telegram earning channels (often mixing English and Bengali slang like 'কোপান', 'Risk নিবো', 'FCFS').",
                kyc_status_note,
                "Rules:",
                "1. Reject (is_scam_or_deposit_trap=true, profit_score=1) any Ponzi/HYIP/fake wallet scheme promising guaranteed short-term returns on user deposits (e.g. 'deposit $300 get $60 in 5 days' or 'Risk নিবো').",
                "2. Reject user withdrawal screenshots, pure news, or dust (< $1 unless instant guaranteed FCFS).",
                "3. Score profit_score from 1 to 10 based on reward-to-effort ratio, certainty (FCFS/guaranteed vs huge lottery), and zero/low capital requirement.",
                "4. Output ONLY valid JSON with these exact keys:",
                "{",
                '  "is_valid_opportunity": boolean,',
                '  "iran_accessible": boolean,',
                '  "is_scam_or_deposit_trap": boolean,',
                '  "profit_score": integer (1-10),',
                '  "title": "short Persian title",',
                '  "platform": "platform or protocol name",',
                '  "reward_estimate": "estimated reward in Persian (e.g. 10 دلار فاند رایگان)",',
                '  "requirement_summary": "cost/KYC/task summary in Persian",',
                '  "iran_notes": "why it works or fails in Iran (Persian)",',
                '  "steps_fa": ["step 1 in Persian", "step 2 in Persian"],',
                '  "reject_reason": "short Persian reason if rejected, else empty string"',
                "}",
            ]
        )

        user_payload = f"POST TEXT:\n{text[:3000]}"
        if reply_context.strip():
            user_payload += f"\n\nREPLIED-TO PARENT POST:\n{reply_context[:1500]}"

        try:
            resp = await self._client.chat.completions.create(
                model=self._model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_payload},
                ],
                response_format={"type": "json_object"},
                temperature=0.1,
            )
            raw_json = resp.choices[0].message.content or "{}"
            data = _extract_json_object(raw_json)
        except Exception as exc:
            return OfferEvaluation(
                is_valid_opportunity=False,
                iran_accessible=False,
                is_scam_or_deposit_trap=False,
                profit_score=0,
                title="",
                platform="",
                reward_estimate="",
                requirement_summary="",
                iran_notes="",
                steps_fa=[],
                links=urls,
                reject_reason=f"خطا در تحلیل هوش مصنوعی: {str(exc)[:120]}",
            )

        score = int(data.get("profit_score") or 0)
        iran_ok = bool(data.get("iran_accessible", False))
        is_scam = bool(data.get("is_scam_or_deposit_trap", False))
        valid = bool(data.get("is_valid_opportunity", False)) and iran_ok and not is_scam and score >= min_score

        reject_reason = str(data.get("reject_reason") or "").strip()
        if not valid and not reject_reason:
            if is_scam:
                reject_reason = "طرح واریزی پرریسک / مشکوک به پانزی"
            elif not iran_ok:
                reject_reason = "غیرقابل انجام از ایران یا نیازمند KYC خارجی"
            elif score < min_score:
                reject_reason = f"امتیاز سودآوری پایین ({score}/10 < {min_score})"
            else:
                reject_reason = "فاقد ارزش عملیاتی"

        steps_raw = data.get("steps_fa") or []
        steps = [str(s).strip() for s in steps_raw if str(s).strip()][:5]

        return OfferEvaluation(
            is_valid_opportunity=valid,
            iran_accessible=iran_ok,
            is_scam_or_deposit_trap=is_scam,
            profit_score=score,
            title=str(data.get("title") or "ایونت کریپتو").strip(),
            platform=str(data.get("platform") or "نامشخص").strip(),
            reward_estimate=str(data.get("reward_estimate") or "نامشخص").strip(),
            requirement_summary=str(data.get("requirement_summary") or "").strip(),
            iran_notes=str(data.get("iran_notes") or "").strip(),
            steps_fa=steps,
            links=urls,
            reject_reason=reject_reason,
        )
