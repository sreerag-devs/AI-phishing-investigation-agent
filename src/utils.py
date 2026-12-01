"""
Utility functions for the AI Phishing Investigation Agent
"""
import re
from typing import List, Dict, Any, Optional
from datetime import datetime


def extract_urls(text: str) -> List[str]:
    """
    Extract URLs from email text using regex patterns.

    Args:
        text: Email content

    Returns:
        List of extracted URLs
    """
    # Pattern to match http://, https://, and www. URLs
    url_pattern = r'(?:(?:https?://)|(?:www\.))[^\s<>"\'{}\[\]\\^`|]+'
    urls = re.findall(url_pattern, text, re.IGNORECASE)

    # Also look for URLs without protocol
    no_protocol_pattern = r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:/[^\s<>"\'{}\[\]\\^`|]*)?\b'
    potential_urls = re.findall(no_protocol_pattern, text)

    # Filter out common false positives
    filtered_urls = []
    for url in potential_urls:
        # Skip if it looks like an email address
        if '@' in url and not url.startswith('http'):
            continue
        # Skip very short domains
        if len(url) < 5:
            continue
        filtered_urls.append(url)

    # Combine and deduplicate
    all_urls = list(set(urls + filtered_urls))

    return all_urls


def extract_email_addresses(text: str) -> List[str]:
    """
    Extract email addresses from text.

    Args:
        text: Email content

    Returns:
        List of email addresses
    """
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    emails = re.findall(email_pattern, text)
    return list(set(emails))


def calculate_text_statistics(text: str) -> Dict[str, Any]:
    """
    Calculate basic statistics about email text.

    Args:
        text: Email content

    Returns:
        Dictionary with text statistics
    """
    words = text.split()
    sentences = re.split(r'[.!?]+', text)

    return {
        'char_count': len(text),
        'word_count': len(words),
        'sentence_count': len([s for s in sentences if s.strip()]),
        'uppercase_ratio': sum(1 for c in text if c.isupper()) / max(len(text), 1),
        'punctuation_ratio': sum(1 for c in text if c in '!?') / max(len(text), 1),
    }


def clean_text(text: str) -> str:
    """
    Clean and normalize text for analysis.

    Args:
        text: Raw text

    Returns:
        Cleaned text
    """
    # Remove extra whitespace
    text = re.sub(r'\s+', ' ', text)
    # Remove special characters but keep basic punctuation
    text = re.sub(r'[^\w\s.,!?@:/\-]', '', text)
    return text.strip()


def is_valid_email(email: str) -> bool:
    """
    Validate email address format.

    Args:
        email: Email address to validate

    Returns:
        True if valid email format
    """
    pattern = r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}$'
    return bool(re.match(pattern, email))


def extract_domain(url_or_email: str) -> Optional[str]:
    """
    Extract domain from URL or email address.

    Args:
        url_or_email: URL or email string

    Returns:
        Domain name or None
    """
    # Handle email addresses
    if '@' in url_or_email:
        parts = url_or_email.split('@')
        if len(parts) == 2:
            return parts[1].lower()

    # Handle URLs
    # Remove protocol
    domain = re.sub(r'^https?://', '', url_or_email, flags=re.IGNORECASE)
    # Remove www prefix
    domain = re.sub(r'^www\.', '', domain, flags=re.IGNORECASE)
    # Remove path
    domain = domain.split('/')[0]
    # Remove port
    domain = domain.split(':')[0]
    # Remove query params
    domain = domain.split('?')[0]

    return domain.lower() if domain else None


def count_pattern_occurrences(text: str, patterns: List[str]) -> int:
    """
    Count occurrences of multiple patterns in text.

    Args:
        text: Text to search
        patterns: List of regex patterns

    Returns:
        Total count of all pattern matches
    """
    count = 0
    text_lower = text.lower()

    for pattern in patterns:
        matches = re.findall(pattern, text_lower, re.IGNORECASE)
        count += len(matches)

    return count


def truncate_text(text: str, max_length: int = 100, suffix: str = "...") -> str:
    """
    Truncate text to maximum length.

    Args:
        text: Text to truncate
        max_length: Maximum length
        suffix: Suffix to append if truncated

    Returns:
        Truncated text
    """
    if len(text) <= max_length:
        return text
    return text[:max_length - len(suffix)] + suffix


def format_risk_score(score: float) -> str:
    """
    Format risk score as percentage.

    Args:
        score: Risk score (0-100)

    Returns:
        Formatted string
    """
    return f"{score:.1f}/100"


def get_timestamp() -> str:
    """
    Get current timestamp as formatted string.

    Returns:
        Timestamp string
    """
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def safe_divide(numerator: float, denominator: float, default: float = 0.0) -> float:
    """
    Safely divide two numbers, returning default if denominator is zero.

    Args:
        numerator: Numerator
        denominator: Denominator
        default: Default value if division by zero

    Returns:
        Result of division or default
    """
    return numerator / denominator if denominator != 0 else default
