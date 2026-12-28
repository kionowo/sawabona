"""Fail closed if a file is added to the documentation publication without review."""
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"
PUBLIC = {
    "ARCHITECTURE.md", "GEOMETRIC-PROOF-EXPLAINED.md", "GETTING-STARTED.md",
    "REFERENCE.md", "SDKS.md", "index.md", "payments.md",
    "contributing/DEVELOPER-GUIDE.md", "contributing/PROJECT-STRUCTURE.md",
    "contributing/TESTING-GUIDE.md", "guides/DEPLOYMENT-GUIDE.md",
    "guides/ISV-ONBOARDING.md", "guides/LIBRARY-USAGE.md",
    "guides/LICENSE-SERVICE-GUIDE.md", "guides/PAYMENT-PROVIDER-INTEGRATION.md",
    "reference/API-REFERENCE.md", "reference/API-SCHEMAS.md",
    "reference/CLI-REFERENCE.md", "reference/ENV-VARS-REFERENCE.md",
    "reference/QUICK-REFERENCE.md", "reference/REFUSAL-CODES.md",
    "security/ENCRYPTION-AT-REST.md", "security/ENTITLEMENT-SIGNING-ED25519.md",
    "security/GEOMETRIC-PROOF.md", "security/OPEN-SOURCE-SECURITY.md",
    "security/PRODUCTION-SECURITY-CHECKLIST.md", "security/SECRETS-MANAGEMENT-GUIDE.md",
    "security/SECURITY-HARDENING.md", "security/SECURITY-OVERVIEW.md",
    "security/THREAT-MODEL.md", "targets/GREEK-TARGETS.md", "targets/ZODIAC-TARGETS.md",
    # Public anchors and known-answer vectors for independent verification.
    "hosted-trust-anchors.json", "security/entitlement_kat.json",
    "security/offline_token_kat.json",
}
# Build input, intentionally excluded from the generated site.
BUILD_ONLY = {"requirements.txt"}
actual = {p.relative_to(DOCS).as_posix() for p in DOCS.rglob("*") if p.is_file()}
unexpected = actual - PUBLIC - BUILD_ONLY
missing = PUBLIC - actual
if unexpected or missing:
    raise SystemExit(f"Documentation inventory mismatch: unexpected={sorted(unexpected)}, missing={sorted(missing)}")
print(f"{len(PUBLIC)} approved public documentation files; {len(BUILD_ONLY)} build-only input.")
