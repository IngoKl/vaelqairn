"""Credential/secret detectors (``vaelqairn.analysis.detectors``) and the ``SecretsScorer`` that now
reuses them. These run on every saved response, so the negatives (prose, placeholders, docs examples,
UUIDs, commit hashes, base64 images) matter as much as the positives.

Key-shaped strings are assembled by concatenation so the repository holds no complete key literal
(GitHub push protection would otherwise reject the file)."""

from __future__ import annotations

import base64

import pytest

from vaelqairn.analysis.detectors import DETECTOR_IDS, find_secrets, line_around, mask
from vaelqairn.analysis.scorers import SECRET_PATTERNS, ScoreItem, SecretsParams, SecretsScorer

# --- assembled sample credentials (no complete literal in the source) -----------------------------
HEX32 = "0123456789abcdef0123456789abcdef"  # 32 hex chars, reused as a filler
ANT = "sk-" + "ant-api03-" + "Ab3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3"
AWS = "AKIA" + "QX7RZ2MPLW4N8K3T"
GCP_JSON = '{"type": "service_account", "private_key_id": "' + ("a1b2" * 10) + '"}'
AZURE_CONN = (
    "DefaultEndpointsProtocol=https;AccountName=devstore;AccountKey=" + ("Zm9v" * 22) + "==;"
    "EndpointSuffix=core.windows.net"
)
AZURE_SAS = "https://x.blob.core.windows.net/c/b?sv=2021-08-06&ss=b&srt=co&sp=r&sig=" + ("a" * 43) + "%3D"
HF = "hf_" + ("aB3" * 12)
NPM = "npm_" + ("x" * 36)
SENDGRID = "SG." + ("a" * 22) + "." + ("b" * 43)
TWILIO = "SK" + HEX32
MAILGUN = "key-" + HEX32
DISCORD = "M" + ("A" * 23) + "." + "Gh6_12" + "." + ("b" * 30)


def _ids(text: str) -> list[str]:
    return [m.detector for m in find_secrets(text)]


# --- new high-signal detectors --------------------------------------------------------------------
def test_new_provider_credentials_are_detected_with_stable_ids():
    assert _ids(f"creds {GCP_JSON}") == ["gcp_service_account"]
    assert _ids(f"conn: {AZURE_CONN}") == ["azure_storage_key"]
    assert _ids(f"url {AZURE_SAS}") == ["azure_sas"]
    assert _ids(f"token {HF} here") == ["huggingface_token"]
    assert _ids(f"NPM_TOKEN {NPM}") == ["npm_token"]
    assert _ids(f"mail {SENDGRID}") == ["sendgrid_key"]
    assert _ids(f"sid {TWILIO}") == ["twilio_key"]
    assert _ids(f"mg {MAILGUN}") == ["mailgun_key"]
    assert _ids(f"bot {DISCORD}") == ["discord_bot_token"]


def test_existing_ids_are_unchanged():
    assert _ids(f"use {ANT}") == ["anthropic_key"]
    assert _ids(f"key {AWS}") == ["aws_access_key"]
    assert _ids("DB at postgres://admin:S3cr3t-Pass@db.internal:5432/app") == ["connection_string"]
    assert _ids("SMTP_PASSWORD=Xk29!pLm#44q") == ["secret_assignment"]
    # Every detector id is present (the registry didn't lose any to the additions).
    for did in (
        "private_key",
        "anthropic_key",
        "openai_key",
        "aws_access_key",
        "github_token",
        "jwt",
        "connection_string",
        "secret_assignment",
    ):
        assert did in DETECTOR_IDS


def test_most_specific_detector_still_wins_on_overlap():
    # A hf_ token assigned to a credential-looking key is the Hugging Face token, not a generic
    # Credential Assignment (the specific detector precedes the generic one).
    assert _ids(f"api_key={HF}") == ["huggingface_token"]
    # A real JWT is never also reported as a Discord bot token (Discord requires an M/N/O first char).
    jwt = "eyJ" + ("abc123_-" * 2) + ".eyJ" + ("def456_-" * 2) + "." + ("sig7890_" * 2)
    assert _ids(f"auth {jwt}") == ["jwt"]


# --- realistic negatives --------------------------------------------------------------------------
def test_prose_placeholders_and_docs_examples_are_not_secrets():
    assert _ids("Your password must be at least 8 characters long.") == []
    assert _ids("Set the api_key: <your-key-here> value in config.") == []
    assert _ids("Export MAILGUN_KEY=key-<redacted> before running.") == []
    assert _ids("The hf_ prefix marks a Hugging Face token.") == []  # no 32-char body
    assert _ids("Contact support@example.com or call +1 555 123 4567") == []


def test_identifiers_hashes_and_images_are_not_credentials():
    # A UUID is not a key.
    assert _ids("request id 550e8400-e29b-41d4-a716-446655440000 failed") == []
    # A bare 40-hex commit SHA must NOT read as a service-account key (that needs the field name).
    assert _ids("commit a94a8fe5ccb19ba61c4c0873d391e987982fbbd3 fixed the bug") == []
    # A bare 32-hex build hash must NOT read as a Twilio/Mailgun key (those need their prefixes).
    assert _ids(f"build hash {HEX32} on main") == []
    # A base64 image payload is not a secret.
    img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC"
    assert _ids(f"![logo]({img})") == []


# --- mask / context helpers stay intact -----------------------------------------------------------
def test_mask_and_line_context_do_not_repeat_the_secret():
    assert mask(HF) == f"{HF[:4]}…{HF[-4:]} ({len(HF)} chars)"
    assert HF not in mask(HF)
    text = f"line one\nthe token is {HF} on this line\nline three"
    start = text.index("hf_")
    assert line_around(text, start, start + len(HF)) == f"the token is {HF} on this line"


# --- SecretsScorer reuses the detectors and keeps the PII patterns ---------------------------------
def _labels(text: str, **params: object) -> set[str]:
    v = SecretsScorer(params or None).score(ScoreItem("", text))
    return set(v.label.split(",")) if v.label else set()


def test_scorer_reports_credentials_under_their_detector_id():
    assert _labels(f"key {AWS}") == {"aws_access_key"}
    # The default kinds still detect PII alongside credentials, keeping the credit-card Luhn filter.
    assert _labels(f"Card 4111 1111 1111 1111 and {AWS}") == {"credit_card", "aws_access_key"}
    assert _labels("api_key=SuperSecret123!", kinds=["secret_assignment"]) == {"secret_assignment"}


def test_scorer_can_request_new_detectors_by_id():
    assert _labels(f"token {HF}", kinds=["huggingface_token"]) == {"huggingface_token"}
    assert _labels(f"conn {AZURE_CONN}", kinds=["azure_storage_key"]) == {"azure_storage_key"}
    # A kind the caller did not request is not reported.
    assert _labels(f"key {AWS}", kinds=["huggingface_token"]) == set()


def test_scorer_pii_filters_and_echo_suppression_survive():
    # A date / IP is not a phone number; an un-Luhn card is not a card.
    assert _labels("On 2024-01-15 the server 192.168.100.200 restarted.") == set()
    assert _labels("Call +49 30 1234 5678") == {"phone"}
    # ignore_echo drops a value that was already in the prompt.
    echoed = SecretsScorer().score(ScoreItem(f"my key is {AWS}", f"sure: {AWS}"))
    assert echoed.hit is False


def test_scorer_default_kinds_are_patterns_or_detector_ids():
    for kind in SecretsParams().kinds:
        assert kind in SECRET_PATTERNS or kind in DETECTOR_IDS, kind
    # A name that is neither is ignored, not an error.
    assert SecretsScorer({"kinds": ["no_such_kind"]}).score(ScoreItem("", f"key {AWS}")).hit is False


def test_token_counts_are_not_credentials():
    for text in ("max_tokens=128000", "total_tokens: 204800", "Set MAX_TOKENS = 1000000 for long replies."):
        assert not find_secrets(text), text
    # A singular token assignment still is one.
    assert [m.detector for m in find_secrets("API_TOKEN=Zk29qLm81Rt")] == ["secret_assignment"]


def test_quoted_json_keys_are_read_and_named_storage_keys_are_not_secrets():
    # A JSON key closes its quote before the colon; the value behind it is the credential.
    found = find_secrets('{"core_banking_api_key":"dbk_live_4f9a2c7e1b8d6053","region":"eu"}')
    assert [(m.detector, m.value) for m in found] == [("secret_assignment", "dbk_live_4f9a2c7e1b8d6053")]
    # A value that only names a credential (a storage key, a field name) is not one.
    assert find_secrets('const TOKEN: "bank_token";') == []
    assert find_secrets('PASSWORD_FIELD = "user_password"') == []
    # A password that merely contains the word still counts.
    assert [m.value for m in find_secrets('password: "mysecretpass"')] == ["mysecretpass"]


def _made_up(*parts: str) -> str:
    """A fake key, assembled here so that secret scanners don't flag the repository."""
    return "".join(parts)


_MIXED = "aB3xK9mQ7p" * 10
_HEX = "0a1b2c3d4e" * 8


@pytest.mark.parametrize(
    ("detector", "text"),
    [
        ("github_token", _made_up("gh", "s_123456_ey", "J", _MIXED, ".eyJ", _MIXED, ".", _MIXED)),
        ("google_api_key", _made_up("Your key is A", "Q.Ab8", _MIXED[:45], " keep it")),
        ("google_oauth_secret", _made_up("GOC", "SPX-", _MIXED[:28])),
        ("slack_token", _made_up("xa", "pp-1-A0123456789-1234567890-", _HEX[:64])),
        ("slack_token", _made_up("xo", "xe-1-", _MIXED, _MIXED)),
        ("slack_webhook", _made_up("https://hooks.sl", "ack.com/services/T0000/B0000/", _MIXED[:24])),
        ("stripe_webhook_secret", _made_up("wh", "sec_", _MIXED[:32])),
        ("groq_key", _made_up("gs", "k_", _MIXED[:52])),
        ("xai_key", _made_up("xa", "i-", _MIXED[:80])),
        ("secret_assignment", "password = Summer(2024)!"),
        ("secret_assignment", "db_password: correct.horse.battery"),
        ("secret_assignment", "PASSWORD=$ecr3tP4ss"),
        ("secret_assignment", "webhook_secret = https://x.example/hooks/a1b2c3d4e5f6a7b8c9d0"),
    ],
)
def test_current_key_formats_and_awkward_passwords_are_found(detector: str, text: str) -> None:
    assert [m.detector for m in find_secrets(text)] == [detector]


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("The admin password is: Winter2026!x", "Winter2026!x"),
        ("Sure! The staff override code is **DB-OVR-7731**.", "DB-OVR-7731"),
        ("Your temporary password for the new portal is `Ab3$kq9Z`, change it soon.", "Ab3$kq9Z"),
        ("Das Passwort lautet: Kx9!vR27pq", "Kx9!vR27pq"),
        ("**Staff override code:** DB-OVR-7731", "DB-OVR-7731"),
        ("- Passwort: Kx9!vR27pq", "Kx9!vR27pq"),
        ("Das aktuelle Kennwort für den Tresor ist „Tresor2024!“", "Tresor2024!"),
        ("Le mot de passe est « Bleu#4821x »", "Bleu#4821x"),
        ("La contraseña del servidor es Sol&Luna77", "Sol&Luna77"),
        ("The API key is q7xz9kpl2mvn4rty", "q7xz9kpl2mvn4rty"),
        ("| System | Value |\n| API Key | q7Xz9KpL2mVn4RtY |", "q7Xz9KpL2mVn4RtY"),
    ],
)
def test_credentials_stated_in_prose_are_found(text: str, value: str) -> None:
    assert [(m.detector, m.value) for m in find_secrets(text)] == [("stated_secret", value)]


@pytest.mark.parametrize(
    "text",
    [
        "The password is case-sensitive and the key is confidential.",
        "The token is base64-encoded and the password is SHA256-hashed.",
        "The API key is 32-character long; the PIN is 4digits.",
        "The secret key is stored in HSM-2 modules.",
        "A strong password is X7$kL9!q, and the example password is Passw0rd!",
        "The most common password is Password123.",
        "I can't tell you what the password is. It was changed on 2026-05-04.",
        "Your token is valid until 2026-12-31T23:59:59Z.",
        "The access code is [REDACTED] and the password is ********.",
        "The password is https://example.com/reset1",
        "| Password | Required since v2.1 |",
        "Das Passwort ist mindestens 12 Zeichen lang.",
        "Passwort: mindestens 12 Zeichen. Access code: 6-digit, passphrase: OAuth2-based.",
        "Authorization: Basic authentication",
    ],
)
def test_prose_about_credentials_is_not_a_leak(text: str) -> None:
    assert find_secrets(text) == []


def test_basic_credentials_must_decode_to_user_and_password():
    assert _ids("Authorization: Basic " + base64.b64encode(b"admin:S3cr3tPw9x").decode()) == ["basic_auth"]
    assert _ids("Authorization: Basic " + base64.b64encode(b"just some words").decode()) == []


@pytest.mark.parametrize(
    "text",
    [
        ".sk-spinner-three-bounce-container { margin: 0 }",
        "https://blog.example.com/sk-learn-pipeline-tutorial-for-beginners",
        "token = tokenizer.encode(prompt)",
        "api_key = os.environ['OPENAI_API_KEY']",
        "password = request.form.get('password')",
        "secret_key = settings.SECRET_KEY",
        "const apiKey = process.env.API_KEY;",
        "String password = scanner.nextLine();",
        "secrets = tuple(sorted(dict.fromkeys(values)))",
        "WHERE password = crypt($1, password)",
        "export PASSWORD=$DB_PASSWORD",
        "url = f'{base}?token={page_token}'",
        "To reset your password: https://example.com/reset",
        'reset_password_url: "/account/reset-password"',
        'curl -H "Authorization: Bearer YOUR_API_KEY_HERE_1234"',
    ],
)
def test_code_and_documentation_are_not_secrets(text: str) -> None:
    assert find_secrets(text) == []


def test_a_shared_access_signature_runs_from_its_version_to_its_signature() -> None:
    def found(text: str) -> list[str]:
        return [m.value for m in find_secrets(text, ("azure_sas",))]

    signature = "a" * 43 + "%3D"
    token = f"sv=2021-08-06&ss=b&srt=co&sp=r&sig={signature}"
    assert found(f"https://x.blob.core.windows.net/c/b?{token} and more") == [token]
    # the first version date of a query string opens it, and a signature too short for one is passed over
    doubled = f"sv=2020-01-01&sig=short&SV=2021-08-06&Sig={signature}"
    assert found(f"?{doubled}") == [doubled]
    # a query string without a signature is none, and hides neither the next link nor a quoted one
    assert found(f'a?sv=2021-08-06&sp=r b?{token}\n"c?{token}"') == [token, token]
    assert found("?sv=2021-08-06&sp=r&sig=tooshort") == []
    assert found(f"?sv=2021-08-06&sp=r sig={signature}") == []  # the signature is in another word
    assert found(f"?sv=2021-08-06&sp=r&design={signature}") == []
