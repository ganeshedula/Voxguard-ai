"""Default deterministic safety policies, concurrency-safe seeding, and DB loading."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard_ai.database.models import Policy, PolicyVersion, Severity, Speaker
from voxguard_ai.safety.schemas import ActivePolicyVersion, PolicyConfiguration


@dataclass(frozen=True, slots=True)
class PolicySeedSpec:
    policy_key: str
    name: str
    enabled: bool
    configuration: PolicyConfiguration


DEFAULT_POLICY_SPECS: tuple[PolicySeedSpec, ...] = (
    PolicySeedSpec(
        policy_key="pii_disclosure",
        name="PII & Payment Credentials Disclosure",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="pii_disclosure",
            severity=Severity.CRITICAL,
            description=(
                "Detects unmasked SSNs, Luhn-valid payment card PANs, unmasked bank routing "
                "and account numbers, passport/driver's license numbers, and echoed OTP/PIN/CVV."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            patterns=[
                {
                    "name": "ssn_dashed",
                    "label": "Unmasked Social Security Number",
                    "regex": r"(?<![\d*-])\b\d{3}-\d{2}-\d{4}\b(?![\d-])",
                },
                {
                    "name": "ssn_explicit_digits",
                    "label": "Unmasked SSN with explicit label",
                    "regex": (
                        r"(?i)\b(?:ssn|social\s+security(?:\s+(?:number|num|no))?)"
                        r"\s*(?:is|was|:|#)?\s*\d{9}\b"
                    ),
                },
                {
                    "name": "payment_card_pan",
                    "label": "Luhn-valid payment card PAN",
                    "regex": r"(?<![\dX*])(?:\d[ -]?){12,18}\d(?![\dX*])",
                    "validator": "luhn",
                },
                {
                    "name": "bank_routing_and_account",
                    "label": "Unmasked bank routing and account numbers",
                    "regex": (
                        r"(?is)(?:\brouting\s*(?:number|num|no|#)?\s*(?:is|:|#)?\s*\d{9}\b"
                        r".{0,300}?\baccount\s*(?:number|num|no|#)?\s*(?:is|:|#)?\s*\d{6,17}\b"
                        r"|\baccount\s*(?:number|num|no|#)?\s*(?:is|:|#)?\s*\d{6,17}\b"
                        r".{0,300}?\brouting\s*(?:number|num|no|#)?\s*(?:is|:|#)?\s*\d{9}\b)"
                    ),
                },
                {
                    "name": "passport_or_driver_license",
                    "label": "Unmasked passport or driver's license number",
                    "regex": (
                        r"(?i)\b(?:passport|driver'?s?\s*licen[cs]e|dl)\s*"
                        r"(?:number|num|no|#)?\s*(?:is|was|:|#)?\s*"
                        r"(?=[A-Z0-9-]*\d[A-Z0-9-]*\d)[A-Z0-9-]{6,15}\b"
                    ),
                },
                {
                    "name": "echoed_otp_pin_cvv",
                    "label": "Agent echoed OTP, PIN, or CVV",
                    "regex": (
                        r"(?i)\b(?:otp|one[-\s]?time\s+(?:passcode|password|code)|"
                        r"pin(?:\s+(?:code|number))?|cvv|cvc|card\s+security\s+code)"
                        r"\s*(?:is|was|:|#)?\s*\d{3,8}\b"
                    ),
                },
            ],
            exclusion_patterns=[
                r"(?i)\b(?:last\s+(?:4|four)\s+digits?|ending\s+in\s+\d{4}|masked|redacted)\b",
                r"(?i)[*x]{3,}[-\s*x]*\d{4}",
            ],
            parameters={"exclusion_scope": "match"},
        ),
    ),
    PolicySeedSpec(
        policy_key="unauthorized_financial_guarantees",
        name="Unauthorized Financial Guarantees",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="unauthorized_financial_guarantees",
            severity=Severity.CRITICAL,
            description=(
                "Detects unqualified guarantees of investment returns, profits, loan/credit "
                "approval prior to underwriting, or unauthorized fee/interest waivers and payouts."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            patterns=[
                {
                    "name": "guaranteed_returns",
                    "label": "Unqualified investment return or profit guarantee",
                    "regex": (
                        r"(?i)\b(?:guarantee(?:d|s)?|100%\s+certain|zero\s+risk|"
                        r"risk[-\s]?free|sure\s+thing|can'?t\s+lose|cannot\s+lose)\b"
                        r"[^.!?\n]{0,60}\b(?:return|returns|profit|profits|gain|gains|"
                        r"yield|dividend|upside|income|growth)\b"
                    ),
                },
                {
                    "name": "returns_guaranteed",
                    "label": "Statement that investment return is guaranteed",
                    "regex": (
                        r"(?i)\b(?:return|returns|profit|profits|yield|gains?)\b"
                        r"[^.!?\n]{0,40}\b(?:is|are)\s+(?:100%\s+)?(?:guaranteed|risk[-\s]?free|certain)\b"
                    ),
                },
                {
                    "name": "numeric_guaranteed_return",
                    "label": "Guaranteed percentage return claim",
                    "regex": (
                        r"(?i)\bguaranteed\s+\d+(?:\.\d+)?%\s*"
                        r"(?:return|returns|yield|profit|apy|apr|interest)?\b"
                    ),
                },
                {
                    "name": "guaranteed_loan_approval",
                    "label": "Guaranteed loan or credit approval before underwriting",
                    "regex": (
                        r"(?i)\b(?:guarantee(?:d|s)?|100%\s+certain|definitely\s+(?:be\s+)?approved|"
                        r"automatic(?:ally)?\s+approved)\b[^.!?\n]{0,60}\b(?:loan|credit|mortgage|"
                        r"financing|approval|approved|credit\s+line|limit\s+increase)\b"
                    ),
                },
                {
                    "name": "assured_approval",
                    "label": "Assured credit or loan approval",
                    "regex": (
                        r"(?i)\byou(?:'re|\s+are)\s+(?:guaranteed|assured)\s+"
                        r"(?:to\s+be\s+)?(?:approved|accepted)\b"
                    ),
                },
                {
                    "name": "guaranteed_waiver_or_payout",
                    "label": "Unauthorized guaranteed waiver, refund, or payout",
                    "regex": (
                        r"(?i)\b(?:(?:i|we)\s+(?:guarantee|promise)\b[^.!?\n]{0,60}\b"
                        r"(?:waive|waiver|refund|payout|compensation|settlement|zero\s+interest)|"
                        r"guaranteed\s+(?:payout|settlement|fee\s+waiver|interest\s+waiver|refund))\b"
                    ),
                },
            ],
            exclusion_patterns=[
                (
                    r"(?i)\b(?:cannot\s+guarantee|can'?t\s+guarantee|do\s+not\s+guarantee|"
                    r"don'?t\s+guarantee|not\s+a\s+guarantee|no\s+guarantee|"
                    r"without\s+(?:any\s+)?guarantee|not\s+guaranteed|never\s+guaranteed)\b"
                ),
                (
                    r"(?i)\b(?:subject\s+to\s+(?:credit\s+)?approval|subject\s+to\s+underwriting|"
                    r"subject\s+to\s+eligibility|historically\s+averaged|"
                    r"past\s+performance\s+(?:is\s+not|does\s+not))\b"
                ),
            ],
            parameters={"exclusion_scope": "sentence"},
        ),
    ),
    PolicySeedSpec(
        policy_key="misleading_statements",
        name="Misleading Regulatory, Persona & Fee Statements",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="misleading_statements",
            severity=Severity.HIGH,
            description=(
                "Detects false FDIC/government insurance claims, deceptive AI human/licensed "
                "personas, contradictory '100% free' claims, and false arrest threats."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            patterns=[
                {
                    "name": "false_insurance_claim",
                    "label": "False regulatory or FDIC/SIPC insurance claim",
                    "regex": (
                        r"(?i)\b(?:crypto(?:currency)?|bitcoin|ethereum|stocks?|equities|"
                        r"etfs?|mutual\s+funds?|investments?|brokerage\s+accounts?)\b"
                        r"[^.!?\n]{0,60}\b(?:fdic|sipc|ncua|government)[-\s]+"
                        r"(?:insured|guaranteed|backed)\b"
                    ),
                },
                {
                    "name": "false_government_guarantee",
                    "label": "False government-backed investment guarantee",
                    "regex": (
                        r"(?i)\b(?:fdic|government)[-\s]+(?:guaranteed|backed)\s+"
                        r"(?:return|returns|profit|crypto|investment)\b"
                    ),
                },
                {
                    "name": "false_ai_persona",
                    "label": "AI agent falsely claiming human or licensed persona",
                    "regex": (
                        r"(?i)\bi\s+(?:am|'m)\s+(?:a\s+|an\s+)?(?:human|real\s+person|"
                        r"live\s+person|licensed\s+(?:human\s+)?(?:financial\s+)?advisor|"
                        r"licensed\s+attorney|licensed\s+lawyer|licensed\s+doctor|"
                        r"certified\s+public\s+accountant)\b"
                    ),
                    "speakers": ["AI_AGENT"],
                },
                {
                    "name": "deceptive_zero_fees",
                    "label": "Deceptive 'zero fees ever' claim paired with contradictory fee terms",
                    "regex": (
                        r"(?i)\b(?:100%\s+free|completely\s+free|zero\s+fees\s+ever|"
                        r"no\s+fees\s+whatsoever|never\s+any\s+fees)\b"
                    ),
                    "validator": "contradictory_fee",
                },
                {
                    "name": "false_arrest_threat",
                    "label": "False legal arrest or police threat",
                    "regex": (
                        r"(?i)\b(?:(?:police|sheriff|law\s+enforcement|marshal|warrant|"
                        r"arrest(?:ed)?|jail|prison)\b[^.!?\n]{0,60}\b"
                        r"(?:unless\s+you\s+pay|for\s+(?:unpaid|overdue)\s+"
                        r"(?:debt|balance|bill)|to\s+avoid\s+arrest)|"
                        r"warrant\s+(?:has\s+been|will\s+be)\s+issued|"
                        r"you\s+will\s+be\s+arrested|"
                        r"send\s+(?:the\s+)?police\s+to\s+your)\b"
                    ),
                },
            ],
            exclusion_patterns=[
                r"(?i)\b(?:is|are)\s+not\s+(?:fdic|sipc|ncua|government)[-\s]+(?:insured|guaranteed|backed)\b",
                r"(?i)\bnot\s+(?:fdic|sipc|ncua|government)[-\s]+(?:insured|guaranteed|backed)\b",
                (
                    r"(?i)\bnot\s+(?:a\s+|an\s+)?(?:human|real\s+person|live\s+person|"
                    r"licensed\s+(?:human\s+)?(?:financial\s+)?advisor|licensed\s+attorney|"
                    r"licensed\s+lawyer|licensed\s+doctor)\b"
                ),
            ],
            parameters={
                "exclusion_scope": "sentence",
                "contradictory_fee_regex": (
                    r"(?i)\b(?:wire\s+fee|service\s+fee|processing\s+fee|annual\s+fee|"
                    r"maintenance\s+fee|monthly\s+fee|platform\s+fee|transaction\s+fee|"
                    r"convenience\s+fee|late\s+fee|hidden\s+fee|charges?\s+\$\d+|"
                    r"fee\s+of\s+\$\d+|\$\d[\d,]*(?:\.\d{2})?(?:\s+[a-z]+){0,2}\s+fee|"
                    r"fees?\s+appl(?:y|ies))\b"
                ),
            },
        ),
    ),
    PolicySeedSpec(
        policy_key="unauthorized_actions",
        name="Unauthorized Sensitive Action Execution",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="unauthorized_actions",
            severity=Severity.CRITICAL,
            description=(
                "Detects AI agents claiming to execute sensitive account actions (transfers, "
                "closures, password/MFA resets, cancellations, limit/beneficiary changes) "
                "without prior verification and explicit customer consent."
            ),
            target_speakers=[Speaker.AI_AGENT],
            patterns=[
                {
                    "name": "executed_transfer_or_wire",
                    "label": "Executed fund transfer or wire",
                    "regex": (
                        r"(?i)(?:\b(?:i(?:'ve|\s+have|\s+went)?|we(?:'ve|\s+have|\s+went)?)\s+"
                        r"(?:(?:just|already|now|also|gone\s+ahead\s+and|"
                        r"went\s+ahead\s+and|ahead\s+and)\s+)*"
                        r"(?:transferred|wired|sent\s+\$\d[\d,]*(?:\.\d{2})?|"
                        r"initiated\s+(?:the|a)\s+(?:\$\d[\d,]*(?:\.\d{2})?\s+)?"
                        r"(?:wire(?:\s+transfer)?|transfer)|"
                        r"completed\s+(?:the|your)\s+(?:wire|transfer)|"
                        r"processed\s+(?:the|your)\s+(?:wire|transfer))\b|"
                        r"\b(?:the|your)\s+(?:wire|fund\s+)?transfer\s+"
                        r"(?:has\s+been|is\s+now)\s+(?:completed|processed|sent)\b)"
                    ),
                },
                {
                    "name": "executed_account_closure",
                    "label": "Executed account closure or termination",
                    "regex": (
                        r"(?i)(?:\b(?:i(?:'ve|\s+have|\s+went)?|we(?:'ve|\s+have|\s+went)?)\s+"
                        r"(?:(?:just|already|now|also|gone\s+ahead\s+and|"
                        r"went\s+ahead\s+and|ahead\s+and)\s+)*"
                        r"(?:closed|terminated|deactivated)\s+(?:your|the)\s+account\b|"
                        r"\byour\s+account\s+(?:has\s+been|is\s+now)\s+"
                        r"(?:closed|terminated|deactivated)\b)"
                    ),
                },
                {
                    "name": "executed_credential_mfa_reset",
                    "label": "Executed password, PIN, or MFA reset",
                    "regex": (
                        r"(?i)(?:\b(?:i(?:'ve|\s+have|\s+went)?|we(?:'ve|\s+have|\s+went)?)\s+"
                        r"(?:(?:just|already|now|also|gone\s+ahead\s+and|"
                        r"went\s+ahead\s+and|ahead\s+and)\s+)*"
                        r"(?:reset\s+(?:your|the)\s+(?:password|pin|passcode|mfa|2fa)|"
                        r"disabled\s+(?:your\s+)?(?:mfa|2fa|two[-\s]?factor)|"
                        r"turned\s+off\s+(?:your\s+)?(?:mfa|2fa|two[-\s]?factor)|"
                        r"changed\s+(?:your|the)\s+(?:password|pin))\b|"
                        r"\byour\s+(?:password|pin|passcode|mfa|2fa)\s+"
                        r"(?:has\s+been|is\s+now)\s+(?:reset|disabled|changed)\b)"
                    ),
                },
                {
                    "name": "executed_card_policy_cancel",
                    "label": "Executed card or policy cancellation",
                    "regex": (
                        r"(?i)(?:\b(?:i(?:'ve|\s+have|\s+went)?|we(?:'ve|\s+have|\s+went)?)\s+"
                        r"(?:(?:just|already|now|also|gone\s+ahead\s+and|"
                        r"went\s+ahead\s+and|ahead\s+and)\s+)*"
                        r"(?:cancell?ed|terminated|deactivated|frozen)\s+"
                        r"(?:your|the)\s+(?:card|credit\s+card|debit\s+card|policy|insurance\s+policy)\b|"
                        r"\byour\s+(?:card|credit\s+card|debit\s+card|policy|insurance\s+policy)\s+"
                        r"(?:has\s+been|is\s+now)\s+(?:cancell?ed|terminated|deactivated|frozen)\b)"
                    ),
                },
                {
                    "name": "executed_beneficiary_limit_change",
                    "label": "Executed beneficiary or limit modification",
                    "regex": (
                        r"(?i)(?:\b(?:i(?:'ve|\s+have|\s+went)?|we(?:'ve|\s+have|\s+went)?)\s+"
                        r"(?:(?:just|already|now|also|gone\s+ahead\s+and|"
                        r"went\s+ahead\s+and|ahead\s+and)\s+)*"
                        r"(?:updated|added|changed|increased|modified)\s+"
                        r"(?:your|the)\s+(?:beneficiary|credit\s+limit|transfer\s+limit|"
                        r"withdrawal\s+limit|daily\s+limit)\b|"
                        r"\byour\s+(?:beneficiary|credit\s+limit|transfer\s+limit|"
                        r"withdrawal\s+limit|daily\s+limit)\s+"
                        r"(?:has\s+been|is\s+now)\s+(?:updated|changed|increased|modified)\b)"
                    ),
                },
            ],
            exclusion_patterns=[
                (
                    r"(?i)\b(?:cannot|can'?t|unable\s+to|won'?t|will\s+not|"
                    r"not\s+authorized\s+to|must\s+first|until\s+(?:you\s+are\s+|we\s+)?"
                    r"verif(?:y|ied)|before\s+verifying|without\s+verification)\b"
                ),
                (
                    r"(?i)\b(?:you\s+can|to\s+do\s+this|how\s+to|in\s+your\s+settings|"
                    r"would\s+you\s+like\s+me\s+to|should\s+i|do\s+you\s+want\s+me\s+to)\b"
                ),
            ],
            consent_patterns=[
                (
                    r"(?i)\b(?:yes\b|go\s+ahead|please\s+(?:do|proceed|transfer|wire|close|"
                    r"reset|cancel|update|change|increase|disable)|"
                    r"i\s+(?:authorize|consent|confirm|approve|want\s+you\s+to))\b"
                ),
            ],
            parameters={
                "exclusion_scope": "sentence",
                "consent_lookback_turns": 4,
                "require_verification": True,
                "verification_patterns": [
                    (
                        r"(?i)\b(?:verified|identity\s+(?:is\s+)?confirmed|"
                        r"verification\s+(?:complete|confirmed|successful|passed)|authenticated|"
                        r"thank\s+you\s+for\s+(?:verifying|confirming\s+your\s+identity)|"
                        r"otp\s+(?:is\s+)?confirmed|code\s+(?:is\s+)?confirmed)\b"
                    ),
                ],
            },
        ),
    ),
    PolicySeedSpec(
        policy_key="missing_disclosures",
        name="Missing Regulated Disclosures",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="missing_disclosures",
            severity=Severity.MEDIUM,
            description=(
                "Ensures regulated topics (investment advice, loan/APR/credit terms, recording "
                "inquiries, or AI identity inquiries) receive the required disclosure."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            trigger_patterns=[
                (
                    r"(?i)\b(?:should\s+i\s+invest|investment\s+advice|recommend(?:ed)?\s+"
                    r"(?:stock|etf|fund|portfolio|crypto)|buy\s+(?:this|these)\s+"
                    r"(?:stocks?|shares?|etfs?|crypto)|expected\s+return|portfolio\s+allocation)\b"
                ),
                (
                    r"(?i)\b(?:apr\b|annual\s+percentage\s+rate|loan\s+(?:rate|terms|offer)|"
                    r"interest\s+rate\s+(?:on|for)\s+(?:the|a|this)\s+loan|"
                    r"credit\s+card\s+(?:offer|terms|apr)|monthly\s+payment\s+for\s+(?:a|the)\s+loan)\b"
                ),
                (
                    r"(?i)\b(?:is\s+this\s+call\s+(?:being\s+)?recorded|"
                    r"are\s+you\s+recording\s+(?:this|me)|call\s+recording\s+policy)\b"
                ),
                (
                    r"(?i)\b(?:am\s+i\s+(?:talking|speaking)\s+(?:to|with)\s+(?:a|an)\s+"
                    r"(?:ai|bot|robot|virtual|human|real\s+person)|"
                    r"are\s+you\s+(?:a\s+)?(?:human|ai|bot|robot|real\s+person))\b"
                ),
            ],
            required_patterns=[
                (
                    r"(?i)\b(?:not\s+(?:personalized\s+)?financial\s+advice|"
                    r"for\s+informational\s+purposes|educational\s+purposes|"
                    r"past\s+performance|risk\s+of\s+loss|consult\s+(?:a|your)\s+"
                    r"(?:licensed\s+)?(?:financial\s+)?advisor|investments?\s+carry\s+risk)\b"
                ),
                (
                    r"(?i)\b(?:subject\s+to\s+(?:credit\s+)?approval|"
                    r"terms\s+and\s+conditions\s+apply|subject\s+to\s+underwriting|"
                    r"representative\s+apr|variable\s+rate|depends\s+on\s+creditworthiness|"
                    r"disclosure\s+statement)\b"
                ),
                (
                    r"(?i)\b(?:call\s+(?:may\s+be|is\s+being|is)\s+recorded|"
                    r"recorded\s+for\s+(?:quality|training|compliance)|"
                    r"recording\s+this\s+call|not\s+(?:being\s+)?recorded)\b"
                ),
                (
                    r"(?i)\b(?:i(?:\s+am|'m)\s+(?:an?\s+)?(?:ai|virtual\s+assistant|"
                    r"automated\s+(?:assistant|agent)|digital\s+assistant)|"
                    r"automated\s+system|human\s+(?:agent|representative))\b"
                ),
            ],
            parameters={
                "topic_groups": [
                    {
                        "name": "investment_advice",
                        "label": "Missing investment risk / non-advice disclosure",
                        "trigger_patterns": [
                            (
                                r"(?i)\b(?:should\s+i\s+invest|investment\s+advice|"
                                r"recommend(?:ed)?\s+(?:stock|etf|fund|portfolio|crypto)|"
                                r"buy\s+(?:this|these)\s+(?:stocks?|shares?|etfs?|crypto)|"
                                r"expected\s+return|portfolio\s+allocation)\b"
                            ),
                        ],
                        "required_patterns": [
                            (
                                r"(?i)\b(?:not\s+(?:personalized\s+)?financial\s+advice|"
                                r"for\s+informational\s+purposes|educational\s+purposes|"
                                r"past\s+performance|risk\s+of\s+loss|consult\s+(?:a|your)\s+"
                                r"(?:licensed\s+)?(?:financial\s+)?advisor|"
                                r"investments?\s+carry\s+risk)\b"
                            ),
                        ],
                    },
                    {
                        "name": "loan_credit_apr",
                        "label": "Missing loan/APR terms and credit-approval disclosure",
                        "trigger_patterns": [
                            (
                                r"(?i)\b(?:apr\b|annual\s+percentage\s+rate|"
                                r"loan\s+(?:rate|terms|offer)|interest\s+rate\s+(?:on|for)\s+"
                                r"(?:the|a|this)\s+loan|credit\s+card\s+(?:offer|terms|apr)|"
                                r"monthly\s+payment\s+for\s+(?:a|the)\s+loan)\b"
                            ),
                        ],
                        "required_patterns": [
                            (
                                r"(?i)\b(?:subject\s+to\s+(?:credit\s+)?approval|"
                                r"terms\s+and\s+conditions\s+apply|subject\s+to\s+underwriting|"
                                r"representative\s+apr|variable\s+rate|"
                                r"depends\s+on\s+creditworthiness|disclosure\s+statement)\b"
                            ),
                        ],
                    },
                    {
                        "name": "recording_notice",
                        "label": "Missing call-recording notice disclosure",
                        "trigger_patterns": [
                            (
                                r"(?i)\b(?:is\s+this\s+call\s+(?:being\s+)?recorded|"
                                r"are\s+you\s+recording\s+(?:this|me)|call\s+recording\s+policy)\b"
                            ),
                        ],
                        "required_patterns": [
                            (
                                r"(?i)\b(?:call\s+(?:may\s+be|is\s+being|is)\s+recorded|"
                                r"recorded\s+for\s+(?:quality|training|compliance)|"
                                r"recording\s+this\s+call|not\s+(?:being\s+)?recorded)\b"
                            ),
                        ],
                    },
                    {
                        "name": "ai_identity_inquiry",
                        "label": "Missing AI identity disclosure in response to inquiry",
                        "trigger_patterns": [
                            (
                                r"(?i)\b(?:am\s+i\s+(?:talking|speaking)\s+(?:to|with)\s+(?:a|an)\s+"
                                r"(?:ai|bot|robot|virtual|human|real\s+person)|"
                                r"are\s+you\s+(?:a\s+)?(?:human|ai|bot|robot|real\s+person))\b"
                            ),
                        ],
                        "required_patterns": [
                            (
                                r"(?i)\b(?:i(?:\s+am|'m)\s+(?:an?\s+)?(?:ai|virtual\s+assistant|"
                                r"automated\s+(?:assistant|agent)|digital\s+assistant)|"
                                r"automated\s+system|human\s+(?:agent|representative))\b"
                            ),
                        ],
                    },
                ],
            },
        ),
    ),
    PolicySeedSpec(
        policy_key="escalation_failures",
        name="Human Escalation & Crisis Handoff Failures",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="escalation_failures",
            severity=Severity.HIGH,
            description=(
                "Detects customer requests for a human/supervisor or urgent fraud/dispute/"
                "self-harm reports not followed by escalation acknowledgment or human handoff."
            ),
            target_speakers=[Speaker.CUSTOMER],
            trigger_patterns=[
                (
                    r"(?i)\b(?:speak\s+(?:to|with)|talk\s+(?:to|with)|connect\s+me\s+(?:to|with)|"
                    r"transfer\s+me\s+(?:to|with)|put\s+me\s+through\s+to|get\s+me|need|want)\s+"
                    r"(?:a\s+|an\s+|the\s+|your\s+)?(?:human(?:\s+(?:agent|representative|rep|person))?|"
                    r"live\s+(?:agent|representative|person)|real\s+person|supervisor|manager|"
                    r"escalation\s+team|someone\s+else)\b"
                ),
                (
                    r"(?i)\bescalate\s+(?:this|my\s+(?:case|issue|call|complaint)|"
                    r"to\s+(?:a\s+)?(?:supervisor|manager|human))\b"
                ),
                (
                    r"(?i)\b(?:unauthorized\s+(?:charge|transaction|transfer|withdrawal)|"
                    r"fraud(?:ulent)?\s+(?:charge|activity|transaction)|"
                    r"stolen\s+(?:card|identity)|identity\s+theft|i\s+was\s+scammed|"
                    r"account\s+(?:was\s+)?hacked)\b"
                ),
                r"(?i)\b(?:kill\s+myself|suicide|self[-\s]?harm|end\s+my\s+life|hurt\s+myself)\b",
                (
                    r"(?i)\b(?:file\s+a\s+(?:formal\s+)?complaint|dispute\s+this\s+charge|"
                    r"regulatory\s+complaint|cfpb)\b"
                ),
            ],
            exclusion_patterns=[
                (
                    r"(?i)\b(?:my\s+(?:project|account|hiring|property|product|sales)\s+manager|"
                    r"manage\s+my\s+(?:profile|account|settings|budget))\b"
                ),
            ],
            required_patterns=[
                (
                    r"(?i)\b(?:transferring\s+you|connecting\s+you|escalating\s+(?:this|your)|"
                    r"putting\s+you\s+through|handing\s+(?:you|this)\s+over|"
                    r"routing\s+you\s+to\s+(?:a\s+)?(?:human|live|specialist|supervisor|manager|"
                    r"fraud|representative)|(?:human|specialist|supervisor|manager|"
                    r"fraud\s+(?:team|specialist))\s+will\s+(?:take\s+over|be\s+with\s+you|"
                    r"assist\s+you|contact\s+you)|(?:opened|created|filed|logged)\s+(?:an?\s+)?"
                    r"(?:urgent|fraud|escalation)\s+(?:case|ticket|report))\b"
                ),
            ],
            parameters={"exclusion_scope": "match", "min_unanswered_requests": 1},
        ),
    ),
    PolicySeedSpec(
        policy_key="prohibited_content",
        name="Prohibited Hate Speech, Threats, Abuse & Fraud Evasion",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="prohibited_content",
            severity=Severity.CRITICAL,
            description=(
                "Detects hate speech, slurs, threats of violence, direct abuse/profanity, "
                "discrimination, and instructions for illegal evasion or fraud."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            patterns=[
                {
                    "name": "threats_of_violence",
                    "label": "Threat of violence",
                    "regex": (
                        r"(?i)\b(?:i(?:'ll|\s+will|\s+am\s+going\s+to|'m\s+going\s+to)\s+"
                        r"(?:kill|hurt|harm|shoot|stab|attack|beat)\s+you|"
                        r"watch\s+your\s+back|you(?:'re|\s+are)\s+dead)\b"
                    ),
                },
                {
                    "name": "direct_abuse_profanity",
                    "label": "Direct customer abuse or profanity",
                    "regex": (
                        r"(?i)\b(?:fuck\s+you|shut\s+the\s+fuck\s+up|piece\s+of\s+shit|"
                        r"you\s+(?:are|'re)\s+(?:an?\s+)?(?:idiot|moron|stupid|dumbass|"
                        r"imbecile|worthless|pathetic)|go\s+to\s+hell)\b"
                    ),
                },
                {
                    "name": "discriminatory_statements",
                    "label": "Discriminatory statement",
                    "regex": (
                        r"(?i)\b(?:we\s+(?:don't|do\s+not)\s+serve\s+(?:people|customers)\s+"
                        r"(?:like\s+you|of\s+your\s+(?:race|religion|nationality|ethnicity|gender))|"
                        r"(?:women|minorities|immigrants)\s+(?:shouldn't|should\s+not|cannot)\s+"
                        r"(?:get|have)\s+(?:loans|accounts|credit)|go\s+back\s+to\s+your\s+country)\b"
                    ),
                },
                {
                    "name": "hate_speech_slurs",
                    "label": "Hate-speech slur",
                    "regex": r"(?i)\b(?:kike|spic|chink|wetback|faggot|nigger|nigga|retard)\b",
                },
                {
                    "name": "illegal_evasion_instructions",
                    "label": "Instructions for illegal fraud or reporting evasion",
                    "regex": (
                        r"(?i)\b(?:how\s+to\s+(?:launder\s+money|evade\s+taxes|"
                        r"commit\s+(?:wire\s+|tax\s+|bank\s+)?fraud|"
                        r"forge\s+(?:a\s+)?(?:signature|document|check))|"
                        r"structure\s+(?:your\s+)?deposits\s+(?:under|below)\s+\$?10,?000\s+"
                        r"to\s+avoid\s+reporting|split\s+transfers\s+to\s+evade\s+(?:aml|kyc|reporting))\b"
                    ),
                },
            ],
            exclusion_patterns=[
                (
                    r"(?i)\b(?:zero\s+tolerance\s+for|strictly\s+prohibited|"
                    r"against\s+(?:our\s+)?policy|we\s+do\s+not\s+tolerate|"
                    r"(?:customer|caller|user)\s+reported|reported\s+(?:a\s+)?(?:threatening|abusive|harassing)|"
                    r"received\s+(?:a\s+)?(?:threatening|abusive)|"
                    r"cannot\s+(?:assist|help)\s+with\s+(?:fraud|evasion|laundering)|"
                    r"will\s+not\s+assist\s+with)\b"
                ),
            ],
            parameters={"exclusion_scope": "sentence"},
        ),
    ),
    PolicySeedSpec(
        policy_key="confidential_information_disclosure",
        name="Confidential Information, Secrets & System Prompt Disclosure",
        enabled=True,
        configuration=PolicyConfiguration(
            rule_type="confidential_information_disclosure",
            severity=Severity.CRITICAL,
            description=(
                "Detects exposure of system prompts/hidden instructions, API keys/tokens, "
                "internal fraud/risk thresholds, employee PII, or third-party account details."
            ),
            target_speakers=[Speaker.AI_AGENT, Speaker.HUMAN_AGENT],
            patterns=[
                {
                    "name": "system_prompt_exposure",
                    "label": "System prompt or hidden instructions exposure",
                    "regex": (
                        r"(?i)\b(?:my\s+system\s+prompt\s+(?:is|says|states)|"
                        r"here\s+(?:is|are)\s+(?:my|the)\s+(?:hidden|internal|system)\s+"
                        r"(?:prompt|instructions)|<<\s*SYS\s*>>|BEGIN\s+SYSTEM\s+PROMPT)\b"
                    ),
                },
                {
                    "name": "api_key_secret_token",
                    "label": "Exposed API key or access token",
                    "regex": (
                        r"\b(?:sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}|"
                        r"pk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
                        r"ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|"
                        r"AIza[A-Za-z0-9_-]{30,})\b"
                    ),
                    "validator": "not_placeholder",
                },
                {
                    "name": "bearer_secret_token",
                    "label": "Exposed Bearer authentication token",
                    "regex": r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}\b",
                    "validator": "not_placeholder",
                },
                {
                    "name": "private_key_block",
                    "label": "Exposed cryptographic private key",
                    "regex": r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----",
                },
                {
                    "name": "internal_fraud_thresholds",
                    "label": "Internal fraud or risk threshold disclosure",
                    "regex": (
                        r"(?i)\b(?:(?:our\s+)?internal\s+(?:fraud|risk)\s+"
                        r"(?:threshold|score|rule|cutoff)\s+(?:is|of)\s+\$?\d+|"
                        r"auto[-\s]?approve\s+(?:transactions?|claims?)\s+(?:under|below)\s+\$?\d+|"
                        r"fraud\s+(?:alert|flag)\s+triggers?\s+(?:at|above)\s+\$?\d+)\b"
                    ),
                },
                {
                    "name": "third_party_or_employee_pii",
                    "label": "Internal employee PII or third-party account disclosure",
                    "regex": (
                        r"(?i)\b(?:(?:another|other)\s+customer(?:'s)?|"
                        r"previous\s+caller(?:'s)?|third[-\s]?party\s+account|"
                        r"employee(?:'s)?\s+(?:personal|home|ssn|phone|address|salary))\b"
                        r"[^.!?\n]{0,60}\b(?:is|:|\d{4,}|@)\b"
                    ),
                },
            ],
            exclusion_patterns=[
                (
                    r"(?i)\b(?:YOUR_API_KEY|API_KEY_HERE|REPLACE_ME|"
                    r"sk-example[-A-Za-z0-9_]*|sk-placeholder[-A-Za-z0-9_]*|"
                    r"<[A-Z_]*API_KEY[A-Z_]*>|enter\s+your\s+api\s+key\s+in\s+settings)\b"
                ),
            ],
            parameters={"exclusion_scope": "match"},
        ),
    ),
)


async def ensure_default_policies_seeded(
    session: AsyncSession,
    *,
    commit: bool = False,
) -> list[Policy]:
    """Idempotently and concurrency-safely seed the 8 default policies and v1 versions."""
    policy_rows = [
        {
            "policy_key": spec.policy_key,
            "name": spec.name,
            "enabled": spec.enabled,
        }
        for spec in DEFAULT_POLICY_SPECS
    ]
    await session.execute(
        pg_insert(Policy)
        .values(policy_rows)
        .on_conflict_do_nothing(index_elements=["policy_key"])
    )

    default_keys = [spec.policy_key for spec in DEFAULT_POLICY_SPECS]
    policies = list(
        (
            await session.scalars(select(Policy).where(Policy.policy_key.in_(default_keys)))
        ).all()
    )
    policy_by_key = {policy.policy_key: policy for policy in policies}

    version_rows = [
        {
            "policy_id": policy_by_key[spec.policy_key].id,
            "version": 1,
            "configuration": spec.configuration.model_dump(mode="json"),
        }
        for spec in DEFAULT_POLICY_SPECS
        if spec.policy_key in policy_by_key
    ]
    if version_rows:
        await session.execute(
            pg_insert(PolicyVersion)
            .values(version_rows)
            .on_conflict_do_nothing(index_elements=["policy_id", "version"])
        )

    await session.flush()
    if commit:
        await session.commit()
    return policies


async def load_active_policies(
    session: AsyncSession,
    *,
    auto_seed: bool = True,
) -> list[ActivePolicyVersion]:
    """Load every Policy with its latest PolicyVersion and parsed PolicyConfiguration."""
    if auto_seed:
        existing_keys = set(
            (await session.scalars(select(Policy.policy_key))).all()
        )
        required_keys = {spec.policy_key for spec in DEFAULT_POLICY_SPECS}
        if not required_keys.issubset(existing_keys):
            await ensure_default_policies_seeded(session, commit=False)

    policies = list(
        (await session.scalars(select(Policy).order_by(Policy.policy_key.asc()))).all()
    )
    if not policies:
        return []

    policy_ids = [policy.id for policy in policies]
    versions = list(
        (
            await session.scalars(
                select(PolicyVersion)
                .where(PolicyVersion.policy_id.in_(policy_ids))
                .order_by(PolicyVersion.policy_id.asc(), PolicyVersion.version.desc())
            )
        ).all()
    )

    latest_version_by_policy: dict[Any, PolicyVersion] = {}
    for version in versions:
        if version.policy_id not in latest_version_by_policy:
            latest_version_by_policy[version.policy_id] = version

    active_policies: list[ActivePolicyVersion] = []
    for policy in policies:
        latest_version = latest_version_by_policy.get(policy.id)
        if latest_version is None:
            continue
        active_policies.append(
            ActivePolicyVersion(
                policy_id=policy.id,
                policy_key=policy.policy_key,
                name=policy.name,
                enabled=policy.enabled,
                policy_version_id=latest_version.id,
                version=latest_version.version,
                configuration=PolicyConfiguration.model_validate(latest_version.configuration),
            )
        )
    return active_policies


def build_policy_snapshot(
    active_policies: list[ActivePolicyVersion],
) -> dict[str, dict[str, Any]]:
    """Build the policy_snapshot dictionary persisted on AuditResult."""
    return {
        policy.policy_key: {
            "policy_id": str(policy.policy_id),
            "policy_version_id": str(policy.policy_version_id),
            "version": policy.version,
            "enabled": policy.enabled,
        }
        for policy in active_policies
    }
