"""Only send authored explanations, never raw evidence, URLs or policy text."""

import os
from typing import Literal

import httpx
from pydantic import BaseModel, Field, ValidationError

from cipher.links import FINDINGS, LinkCheck

HELP = (
    "Forward a text or send a link here. I'll check the wording and links, explain "
    "what looks suspicious and suggest what to do. I don't open sites or verify who sent the message.\n\n"
    "Don't forward active codes, passwords or banking details. Send /privacy for details."
)
PRIVACY = (
    "This chat service and Cipher receive the text. Cipher skips its audit log and "
    "keeps a fingerprint of the delivery ID to avoid duplicate replies. Your chat "
    "provider may retain the conversation. Don't send passwords, live codes or account details."
)
UNAVAILABLE = (
    "I couldn't check this message right now. Try again later. Avoid opening its links in the meantime."
)
NO_TEXT = "I can only check text. I can't read screenshots, audio or files. Forward the original text if available."

# Wording is keyed by stable threat_intel signal IDs. Avoid claiming to know the
# original sender even if the forwarded text contains a plausible sender header.
REASONS = {
    "changed_number_payment": "It combines a changed phone or number with a request for money.",
    "credential_harvest": "It asks for a private code, PIN or other login details.",
    "upi_pin_collect_fraud": "It asks for your UPI PIN to receive money.",
    "spoofed_sender": "The sender label in the text imitates a known one.",
    "brand_sender_mismatch": "The sender label in the text doesn't match the brand.",
    "blocklisted_sender": "The sender label in the text matches Cipher's blocklist.",
    "authority_extortion": "It uses threats involving an authority or service cutoff.",
    "job_task_scam": "It promises earnings for simple online tasks.",
    "lottery_prize": "It uses a prize or reward to get you to act.",
    "delivery_smishing": "It mentions a held parcel or customs payment.",
    "kyc_account_phishing": "It pressures you about identity checks or losing account access.",
    "urgency_pressure": "It pushes you to act quickly.",
    "adversarial_obfuscation": "It disguises words with unusual characters or spacing.",
    "promotional_marketing": "It uses promotional language.",
}


class Signal(BaseModel):
    id: str
    score_impact: float = Field(allow_inf_nan=False)
    severity: str


class LinkAnalysis(BaseModel):
    links: list[LinkCheck] = Field(default_factory=list)
    only_links: bool = False


class Score(BaseModel):
    prediction: Literal["legit", "spam", "scam"]
    verdict: Literal["ALLOW", "FLAG_REVIEW", "BLOCK"]
    risk_score: float = Field(ge=0, le=100)
    signal_details: list[Signal]
    url_analysis: LinkAnalysis = Field(default_factory=LinkAnalysis)


LINK_LABELS = {
    "LIKELY_SCAM": "Likely scam",
    "SUSPICIOUS": "Suspicious",
    "UNKNOWN": "Destination unknown",
    "NO_OBVIOUS_RISK": "No obvious warning signs",
}


def explain_links(links: list[LinkCheck]) -> str:
    # Preserve positions even when prioritizing the riskiest links in a long list.
    ordered = sorted(enumerate(links, 1), key=lambda item: list(LINK_LABELS).index(item[1].verdict))
    lines = []
    for index, link in ordered[:5]:
        name = f"Link {index}" if len(links) > 1 else "Link"
        reasons = [FINDINGS[key].reason for key in link.signals if key in FINDINGS][:2]
        lines.append(f"{name} — {LINK_LABELS[link.verdict]}")
        lines.extend(f"• {reason}" for reason in reasons)
    if len(links) > 5:
        lines.append(f"Showing the 5 highest-priority results out of {len(links)} links.")
    lines.append("Address check only. I didn't open the page or follow redirects.")
    return "\n".join(lines)


def explain(score: Score) -> str:
    links = score.url_analysis.links
    if links and score.url_analysis.only_links:
        warning = any(link.verdict != "NO_OBVIOUS_RISK" for link in links)
        advice = (
            "Avoid opening it. Use the official app or a known address instead."
            if warning
            else "I can't confirm the page is safe. Verify the source before signing in or paying."
        )
        return f"{explain_links(links)}\n\nWhat to do: {advice}"

    signals = sorted(score.signal_details, key=lambda s: -s.score_impact)
    ids = {signal.id for signal in signals}
    reasons = list(
        dict.fromkeys(REASONS[s.id] for s in signals if s.score_impact > 0 and s.id in REASONS)
    )[:3]
    serious = any(s.severity in ("high", "critical") for s in signals)
    if score.prediction == "scam" or (score.verdict == "BLOCK" and serious):
        title = "Likely scam"
        fallback = "The wording resembles messages the model classifies as scams."
    elif score.prediction == "spam" and not serious:
        title = "Likely spam"
        fallback = "The wording resembles unsolicited advertising."
    elif score.verdict != "ALLOW" or serious or score.risk_score >= 45:
        title = "Suspicious — verify first"
        fallback = "Cipher flagged the message but couldn't identify a specific scam."
    else:
        title = "No clear scam detected"
        fallback = (
            "It resembles a routine verification or transaction alert."
            if "protective_transactional" in ids
            else "The text didn't trigger a strong scam warning."
        )

    if "upi_pin_collect_fraud" in ids:
        advice = "Don't enter your PIN or approve a payment to collect money."
    elif "changed_number_payment" in ids:
        advice = (
            "Call the person on their old number or check with a mutual contact before sending money."
        )
    elif "credential_harvest" in ids or "protective_transactional" in ids:
        advice = "Never share a one-time code or PIN. Check the request in the official app."
    elif "job_task_scam" in ids:
        advice = "Don't pay a deposit to unlock work or earnings."
    elif "delivery_smishing" in ids:
        advice = "Check the tracking number directly with the courier. Avoid links in the message."
    elif "kyc_account_phishing" in ids:
        advice = "Open your bank's app directly. Don't use the link or phone number in the message."
    elif any(link.verdict != "NO_OBVIOUS_RISK" for link in links):
        advice = "Avoid opening the link. Use the official app or a known address instead."
    else:
        advice = (
            "I can't verify the sender. Check unexpected requests through a contact you already trust."
        )

    if not reasons and not links:
        reasons.append(fallback)
    sections = [f"{title}  ·  Risk {score.risk_score:g}/100"]
    if reasons:
        sections.append("\n".join(f"• {reason}" for reason in reasons))
    if links:
        sections.append(explain_links(links))
    return "\n\n".join([*sections, f"What to do: {advice}"])


async def reply(
    client: httpx.AsyncClient, text: str, *, caption: bool = False, mismatch: bool = False
) -> str:
    text = text.strip()
    if not text:
        return NO_TEXT
    if len(text) > 2000:
        return "This text exceeds 2,000 characters. I haven't checked it. Send a shorter section including any links."
    if not caption and text.casefold() in {"/start", "/help", "help", "hi", "hello"}:
        return HELP
    if not caption and text.casefold() == "/privacy":
        return PRIVACY

    url = os.getenv("CIPHER_CHAT_API_URL", "http://127.0.0.1:8000").rstrip("/")
    key = os.getenv("CIPHER_API_KEY")
    try:
        response = await client.post(
            f"{url}/score",
            json={"message": text, "record_audit": False},
            headers={"X-API-Key": key} if key else {},
            timeout=4,
        )
        response.raise_for_status()
        score = Score.model_validate_json(response.content)
    except (httpx.HTTPError, ValidationError):
        return UNAVAILABLE
    prefix = "Caption only. I couldn't check the attachment.\n\n" if caption else ""
    if mismatch:
        warning = "Suspicious link — the displayed address and the actual destination differ."
        advice = "What to do: Don't tap the label. Open the official app or use a trusted address."
        if score.prediction == "scam" or any(
            item.verdict == "LIKELY_SCAM" for item in score.url_analysis.links
        ):
            return prefix + warning + "\n\n" + explain(score)
        return prefix + warning + "\n\n" + advice
    return prefix + explain(score)
