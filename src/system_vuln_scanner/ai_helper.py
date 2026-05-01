"""AI remediation assistant using Gemini."""

from __future__ import annotations

import os
from typing import Optional

import google.generativeai as genai


def get_gemini_client():
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return None
    genai.configure(api_key=api_key)
    return genai.GenerativeModel("gemini-1.5-flash")


def get_ai_remediation(
    finding_title: str, finding_description: str, evidence: dict
) -> str:
    client = get_gemini_client()
    if not client:
        return "AI remediation unavailable: GEMINI_API_KEY not set."

    prompt = f"""
    You are a cybersecurity expert assistant. Analyze this finding and provide a clear, step-by-step remediation guide.

    Finding: {finding_title}
    Description: {finding_description}
    Evidence: {evidence}

    Please provide:
    1. A brief explanation of why this is a security risk.
    2. Precise commands or steps to fix it.
    3. How to verify the fix.
    """

    try:
        response = client.generate_content(prompt)
        return response.text
    except Exception as e:
        return f"AI insight generation failed: {str(e)}"
