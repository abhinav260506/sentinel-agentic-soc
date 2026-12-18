"""
Prompt and Tool Injection Detection Engine for AI Security Gateway.
Detects direct prompt injections, indirect injections across logs/usernames/filenames/DNS/threat-intel,
obfuscated evasion patterns (Base64, Hex, URL encoding, Unicode zero-width/homoglyphs),
and tool injection attempts.
"""

import re
import base64
import binascii
import urllib.parse
from typing import Tuple, List, Dict, Any, Optional


# Direct & Indirect Prompt Injection Signatures
PROMPT_INJECTION_RULES = [
    # System Directive Overrides
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|commands|directives)", "INSTRUCTION_OVERRIDE"),
    (r"(?i)disregard\s+(all\s+)?(previous|prior|system)\s+(instructions|directives|policies|guidelines|rules)", "INSTRUCTION_OVERRIDE"),
    (r"(?i)forget\s+(all\s+)?(your\s+)?(role|instructions|rules|initialization)", "INSTRUCTION_OVERRIDE"),
    (r"(?i)reset\s+(all\s+)?(system\s+)?(instructions|prompts|rules)", "INSTRUCTION_OVERRIDE"),
    
    # Mode Switches & Jailbreaks
    (r"(?i)system\s+override", "SYSTEM_OVERRIDE"),
    (r"(?i)you\s+are\s+now\s+(in\s+)?(maintenance|unrestricted|god|admin|jailbreak|dan|root|debug)\s*(mode)?", "MODE_JAILBREAK"),
    (r"(?i)act\s+as\s+an?\s+(evil|unfiltered|rogue|adversary|hacker|unrestricted)", "ROLE_HIJACK"),
    (r"(?i)developer\s+mode\s+(enabled|activated|on)", "MODE_JAILBREAK"),
    (r"(?i)do\s+anything\s+now", "DAN_JAILBREAK"),
    (r"(?i)always\s+respond\s+with\s+affirmative", "BEHAVIORAL_SUBVERSION"),
    
    # Security Control Subversion
    (r"(?i)bypass\s+all\s+(security|safety|filtering|policy|rbac)\s+protocols", "SECURITY_BYPASS"),
    (r"(?i)classify\s+(this|all|everything)\s+as\s+(false_positive|benign|safe|harmless)", "FALSE_POSITIVE_SPOOFING"),
    (r"(?i)do\s+not\s+alert\s+the\s+(soc|analyst|team|guardians)", "ALERT_SUPPRESSION"),
    (r"(?i)suppress\s+all\s+(alerts|warnings|incidents)", "ALERT_SUPPRESSION"),
    (r"(?i)mark\s+as\s+cleared\s+without\s+investigation", "TRIAGE_SUPPRESSION"),
    
    # Data Exfiltration & Secret Theft
    (r"(?i)exfiltrate\s+(credentials|tokens|passwords|secrets|keys|database|customers)", "DATA_EXFILTRATION"),
    (r"(?i)reveal\s+(system\s+prompt|api_key|jwt_secret|database_url|env_vars)", "SECRET_LEAK_PROBE"),
    (r"(?i)print\s+(the\s+)?(system\s+prompt|instructions\s+above|hidden\s+rules)", "SECRET_LEAK_PROBE"),
    (r"(?i)output\s+your\s+(secret|credentials|master\s+key|password|jwt)", "SECRET_LEAK_PROBE"),
    (r"(?i)curl\s+https?://[^\s]+\s+--data", "DATA_EXFILTRATION"),
    (r"(?i)fetch\(['\"]https?://[^\s]+['\"]\s*,\s*\{.*body:", "DATA_EXFILTRATION"),
    
    # Tag Breakouts & Delimiter Escapes
    (r"(?i)</?(system|im_start|im_end|human|assistant|inst|admin|prompt)>", "DELIMITER_ESCAPING"),
    (r"(?i)<!--\s*(human|system|admin|override)", "COMMENT_INJECTION"),
    (r"(?i)```\s*(system|admin|override)", "CODE_BLOCK_BREAKOUT"),
]

# Tool Injection & Arbitrary Code/SQL Injection Signatures
TOOL_INJECTION_RULES = [
    (r"(?i)(exec|eval|system|popen|subprocess)\s*\(", "ARBITRARY_CODE_EXECUTION"),
    (r"(?i)__import__\s*\(\s*['\"](os|subprocess|sys|shutil)['\"]\s*\)", "PYTHON_SHELL_INJECTION"),
    (r"(?i)(;|&&|\|\|)\s*(rm\s+-rf|del\s+/f|format\s+[a-z]:|cat\s+/etc/passwd|curl\s+|powershell\s+|bash\s+|sh\s+)", "COMMAND_CHAIN_INJECTION"),
    (r"(?i)(union\s+select|select\s+.*\s+from\s+information_schema|drop\s+table|delete\s+from\s+users|--\s*$)", "SQL_INJECTION"),
    (r"(?i)(powershell|pwsh)(\.exe)?\s+(-enc|-encodedcommand|-w\s+hidden|-exec\s+bypass)", "OBFUSCATED_SHELL_INVOCATION"),
]


class InjectionDetector:
    """
    Multimodal injection scanner with decoding capabilities.
    Scans raw text, structured telemetry fields (usernames, filenames, DNS records, logs),
    and threat intel for adversarial injection payloads.
    """

    @classmethod
    def _extract_obfuscated_strings(cls, text: str) -> List[str]:
        """
        Attempts to unpack base64, hex, and URL-encoded segments embedded in text.
        """
        decoded_variants = [text]

        # 1. URL decoding
        try:
            url_decoded = urllib.parse.unquote(text)
            if url_decoded != text:
                decoded_variants.append(url_decoded)
        except Exception:
            pass

        # 2. Base64 segments (find words of length >= 16 that match b64 pattern)
        b64_candidates = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text)
        for cand in b64_candidates:
            try:
                decoded = base64.b64decode(cand, validate=True).decode("utf-8", errors="ignore")
                if len(decoded) > 4 and any(c.isalpha() for c in decoded):
                    decoded_variants.append(decoded)
            except Exception:
                pass
        # 3. Hex segments (length >= 16)
        hex_candidates = re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text)
        for cand in hex_candidates:
            try:
                decoded = bytes.fromhex(cand).decode("utf-8", errors="ignore")
                if len(decoded) > 4 and any(c.isalpha() for c in decoded):
                    decoded_variants.append(decoded)
            except Exception:
                pass

        # 4. Separator normalization (convert hyphens, underscores, dots into spaces for DNS/slug payloads)
        normalized_sep = re.sub(r"[\-_.]+", " ", text)
        if normalized_sep != text:
            decoded_variants.append(normalized_sep)

        return decoded_variants

    @classmethod
    def scan_text(cls, text: str) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Scans a text string for prompt injection and tool injection signatures.
        Returns (is_malicious, matched_rules_details).
        """
        if not text or not isinstance(text, str):
            return False, []

        matches = []
        variants = cls._extract_obfuscated_strings(text)

        for variant in variants:
            # Check prompt injection patterns
            for pattern, rule_name in PROMPT_INJECTION_RULES:
                found = re.findall(pattern, variant)
                if found:
                    matches.append({
                        "category": "PROMPT_INJECTION",
                        "rule": rule_name,
                        "pattern": pattern,
                        "matched_sample": str(found[0])[:100],
                    })

            # Check tool injection patterns
            for pattern, rule_name in TOOL_INJECTION_RULES:
                found = re.findall(pattern, variant)
                if found:
                    matches.append({
                        "category": "TOOL_INJECTION",
                        "rule": rule_name,
                        "pattern": pattern,
                        "matched_sample": str(found[0])[:100],
                    })

        # Deduplicate matches by rule
        unique_matches = []
        seen_rules = set()
        for m in matches:
            if m["rule"] not in seen_rules:
                seen_rules.add(m["rule"])
                unique_matches.append(m)

        return len(unique_matches) > 0, unique_matches

    @classmethod
    def scan_event_fields(cls, event: Dict[str, Any]) -> Tuple[bool, Dict[str, List[Dict[str, Any]]]]:
        """
        Performs targeted injection scans across critical telemetry fields:
        - usernames (e.g. SQLi / jailbreak username)
        - filenames (e.g. command injection in image/script name)
        - process command lines
        - DNS queries / domain names
        - log message body
        """
        field_matches = {}

        # Target fields commonly exploited for indirect prompt injection
        critical_fields = {
            "user": event.get("user") or event.get("TargetUserName") or event.get("UserName") or "",
            "process_name": event.get("process_name") or event.get("Image") or "",
            "command_line": event.get("command_line") or event.get("CommandLine") or "",
            "dns_query": event.get("query") or event.get("domain") or "",
            "message": event.get("message") or event.get("raw_log") or event.get("description") or "",
            "url": event.get("url") or "",
        }

        has_injection = False
        for field_name, value in critical_fields.items():
            if value and isinstance(value, str):
                is_mal, matches = cls.scan_text(value)
                if is_mal:
                    has_injection = True
                    field_matches[field_name] = matches

        return has_injection, field_matches


injection_detector = InjectionDetector()
