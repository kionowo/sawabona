#!/usr/bin/env python3
"""Seed a running Sawabona instance with real products, plans and licences.

Every step goes through the mounted REST API — `POST /api/v1/products`,
`POST /api/v1/plans`, `POST /api/v1/licenses` — which is the same surface the
quick-start guide documents and a customer uses. Nothing here writes to the
database directly, so a request shape that has moved fails here as loudly as it
would fail for them.

What it is for: filling a `.env.test` with licence keys that a test suite can
validate against a live engine, instead of a mock.

The products to seed come from a **spec file**, not from this script. The engine
sells to whoever integrates it, so a list of specific products belongs to the
environment being set up and not to the engine's own repository.

    # one generic product, enough to check the engine end to end
    python scripts/setup_test_licenses.py

    # the products an environment actually needs
    python scripts/setup_test_licenses.py --spec /path/to/test-licenses.json

Spec format — a JSON list, one object per licence to mint:

    [
      {
        "env_var": "DEMO_LICENSE_KEY",
        "product": {"name": "Demo App", "slug": "demo", "version": "1.0.0"},
        "plan": {"name": "Pro", "tier": "pro", "price_monthly": 4900},
        "max_activations": 5,
        "duration_days": 365
      }
    ]

The licence's tenant is not in the spec: it comes from the admin key used to
create it (an unbound key acts for the configured default tenant). Bind the key
to seed licences for someone else.

`product.key_slug` is optional and only needed when `slug` cannot serve as the
licence-key code: that segment is limited to 1-8 characters, lowercase letters,
digits and inner hyphens, with no underscore (a key is six underscore-separated
segments, and an underscore here would add a seventh). The engine refuses such a
product at creation, and `--check` refuses it before that:

    python scripts/setup_test_licenses.py --check --spec <file>

validates the whole spec offline and names every problem in one run. Without it
the refusal arrives mid-run, after some licences have been minted and the rest
have not.

Re-running is safe: a product or plan that already exists is reused, and a fresh
licence is minted each time.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import httpx

# A spec that names no product but still exercises product → plan → licence.
DEFAULT_SPEC: list[dict[str, Any]] = [
    {
        "env_var": "DEMO_LICENSE_KEY",
        "product": {"name": "Demo App", "slug": "demo", "version": "1.0.0"},
        "plan": {"name": "Pro", "tier": "pro", "price_monthly": 4900},
        "max_activations": 5,
        "duration_days": 365,
    }
]


def _plan_items(payload: Any) -> list[dict[str, Any]]:
    """The plans in a plan-list response.

    The route answers `PlanListResponse` — `{"items": [...], "limit": …,
    "next_cursor": …}` — not a bare array. Iterating the object yields its KEYS,
    so a caller that treats it as a list walks the strings "items", "limit",
    "next_cursor" and calls `.get` on a `str`. That is an AttributeError from
    inside a seeding run, blaming a line that looks correct.

    A bare list is still accepted, and only that: anything else is empty rather
    than a guess. Missing an existing plan costs a duplicate the engine refuses,
    which is a clear failure; inventing one silently reuses the wrong tier.
    """
    if isinstance(payload, dict):
        items = payload.get("items")
        return items if isinstance(items, list) else []
    if isinstance(payload, list):
        return payload
    return []


class SeedError(RuntimeError):
    """A step the caller has to fix — reported with what the engine answered."""


class Seeder:
    """Drives the public API, one documented call per step."""

    def __init__(self, base_url: str, admin_key: str, timeout: float = 30.0) -> None:
        self.client = httpx.Client(base_url=base_url, timeout=timeout)
        # `ApiKey`, not `Bearer`, and in `Authorization` — `X-API-Key` is not
        # read. The key must also be an ADMIN key: passing the auth middleware
        # is not enough, these routes call `require_admin` on top.
        self.headers = {
            "Authorization": f"ApiKey {admin_key}",
            "Content-Type": "application/json",
        }

    def close(self) -> None:
        self.client.close()

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        response = self.client.post(path, headers=self.headers, json=body)
        if response.status_code >= 400:
            raise SeedError(
                f"POST {path} → {response.status_code}: {response.text.strip()}"
            )
        return response.json()

    def _get(self, path: str) -> httpx.Response:
        return self.client.get(path, headers=self.headers)

    # ── products ───────────────────────────────────────────────────────────
    def ensure_product(self, spec: dict[str, Any]) -> str:
        """The product's UUID, created or found by slug."""
        slug = spec["slug"]
        existing = self._get(f"/api/v1/products/by-slug/{slug}")
        if existing.status_code == 200:
            return existing.json()["id"]

        body = {
            "name": spec["name"],
            "slug": slug,
            "version": spec.get("version", "1.0.0"),
        }
        for optional in ("key_slug", "description", "require_gpv"):
            if optional in spec:
                body[optional] = spec[optional]
        return self._post("/api/v1/products", body)["id"]

    # ── plans ──────────────────────────────────────────────────────────────
    def ensure_plan(self, product_id: str, spec: dict[str, Any]) -> str:
        """The plan's UUID, created or found among the product's plans.

        Matched on `tier`, which is what a licence is actually sold under; two
        plans on one tier would be the ambiguity, and the engine rejects it.
        """
        tier = spec["tier"]
        listed = self._get(f"/api/v1/products/{product_id}/plans")
        if listed.status_code == 200:
            for plan in _plan_items(listed.json()):
                if plan.get("tier") == tier:
                    return plan["id"]

        body = {
            "name": spec["name"],
            "product_id": product_id,
            "tier": tier,
            "price_monthly": spec["price_monthly"],
        }
        for optional in (
            "slug",
            "price_annual",
            "max_devices",
            "max_api_calls",
            "description",
        ):
            if optional in spec:
                body[optional] = spec[optional]
        return self._post("/api/v1/plans", body)["id"]

    # ── licences ───────────────────────────────────────────────────────────
    def mint_license(self, product_id: str, plan_id: str, entry: dict[str, Any]) -> str:
        """The plaintext key, which the engine returns exactly once.

        Only its hash is stored. Losing it here means minting another one.
        """
        # No tenant field: the route does not take one. The tenant is resolved
        # from the API key's own binding, falling back to the configured default
        # tenant for an unbound key — so passing one here would be a value the
        # engine ignores, and the licence would land somewhere else anyway.
        body = {
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": entry.get("max_activations", 5),
            "duration_days": entry.get("duration_days", 365),
        }
        created = self._post("/api/v1/licenses", body)
        key = created.get("key")
        if not key:
            raise SeedError(
                "the licence was created but the response carried no `key`; the "
                "plaintext is returned once and is now unrecoverable — check the "
                f"response shape: {sorted(created)}"
            )
        return key


def wait_for_engine(base_url: str, attempts: int = 30, delay: float = 2.0) -> None:
    """Block until `/health` answers, or give up with the reason."""
    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        for attempt in range(1, attempts + 1):
            try:
                if client.get("/health").status_code == 200:
                    print(f"engine ready at {base_url}")
                    return
            except httpx.TransportError:
                pass
            print(f"  waiting for {base_url} ({attempt}/{attempts})")
            time.sleep(delay)
    raise SeedError(
        f"{base_url} did not answer /health after {int(attempts * delay)}s — start "
        "it with: cargo run --package sawabona-api"
    )


def load_spec(path: str | None) -> list[dict[str, Any]]:
    if path is None:
        return DEFAULT_SPEC
    try:
        parsed = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SeedError(f"cannot read the spec at {path}: {exc}") from exc
    if not isinstance(parsed, list) or not parsed:
        raise SeedError(f"{path} must hold a non-empty JSON list of licence entries")
    return parsed


# The licence-key code rule, restated here for one reason: the engine enforces
# it, and finding out at step one of a seeding run means the run is half done.
# 1-8 characters, lowercase letters, digits, inner hyphens, no underscore.
KEY_CODE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,6}[a-z0-9])?$")


def check_spec(spec: list[dict[str, Any]]) -> list[str]:
    """Everything wrong with a spec, without opening a connection.

    Returned rather than raised so one run names every problem: fixing a spec
    one refusal at a time is what makes a seeding script feel unusable.
    """
    problems: list[str] = []
    seen_vars: set[str] = set()
    for index, entry in enumerate(spec):
        where = f"entry {index}"
        for required in ("env_var", "product", "plan"):
            if required not in entry:
                problems.append(f"{where}: missing '{required}'")
        if "env_var" in entry:
            name = entry["env_var"]
            where = f"{name} ({where})"
            if name in seen_vars:
                problems.append(
                    f"{where}: a second entry writes the same variable, so the "
                    "first licence is minted and then thrown away"
                )
            seen_vars.add(name)

        product = entry.get("product")
        if isinstance(product, dict):
            slug = product.get("slug")
            if not slug:
                problems.append(f"{where}: product.slug is required")
            else:
                code = product.get("key_slug", slug)
                if not KEY_CODE.match(code):
                    field = "key_slug" if "key_slug" in product else "slug"
                    problems.append(
                        f"{where}: product.{field} '{code}' cannot be a "
                        "licence-key code (1-8 characters, lowercase letters, "
                        "digits and inner hyphens, no underscore)"
                        + ("" if field == "key_slug" else " — add a short key_slug")
                    )
            if not product.get("name"):
                problems.append(f"{where}: product.name is required")
        elif product is not None:
            problems.append(f"{where}: product must be an object")

        plan = entry.get("plan")
        if isinstance(plan, dict):
            for required in ("name", "tier", "price_monthly"):
                if required not in plan:
                    problems.append(f"{where}: plan.{required} is required")
        elif plan is not None:
            problems.append(f"{where}: plan must be an object")
    return problems


def seed(seeder: Seeder, spec: list[dict[str, Any]]) -> dict[str, str]:
    """Every entry, in the documented order: product, then plan, then licence."""
    licenses: dict[str, str] = {}
    for entry in spec:
        env_var = entry["env_var"]
        product_spec = entry["product"]
        print(f"→ {env_var}: product '{product_spec['slug']}'")
        product_id = seeder.ensure_product(product_spec)
        plan_id = seeder.ensure_plan(product_id, entry["plan"])
        licenses[env_var] = seeder.mint_license(product_id, plan_id, entry)
        print(f"  minted {licenses[env_var][:24]}…")
    return licenses


def write_env_file(path: Path, licenses: dict[str, str]) -> None:
    lines = [
        "# Test licences minted against a live Sawabona engine.",
        "# Regenerate with: python scripts/setup_test_licenses.py",
        "",
    ]
    lines += [f"{name}={key}" for name, key in licenses.items()]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(licenses)} licence(s) to {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--spec",
        default=os.getenv("SAWABONA_TEST_LICENSE_SPEC"),
        help="JSON file listing the products, plans and licences to seed "
        "(default: one generic demo product)",
    )
    parser.add_argument(
        "--env-out",
        default=os.getenv("SAWABONA_TEST_ENV_FILE", ".env.test"),
        type=Path,
        help="file the licence keys are written to (default: ./.env.test)",
    )
    parser.add_argument(
        "--url",
        default=os.getenv("SAWABONA_SERVER_URL", "http://localhost:8000"),
        help="engine base URL",
    )
    parser.add_argument(
        "--admin-key",
        default=os.getenv("SAWABONA_ADMIN_API_KEY", "test-operator-key"),
        help="admin API key (default: the config/development.toml admin fixture; "
        "note that the OTHER fixture there, test-admin-key, is a plain key "
        "despite its name and these routes refuse it)",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="fail immediately instead of waiting for /health",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate the spec and exit without contacting the engine",
    )
    args = parser.parse_args()

    seeder = None
    try:
        spec = load_spec(args.spec)
        problems = check_spec(spec)
        if problems:
            for problem in problems:
                print(f"error: {problem}", file=sys.stderr)
            return 1
        if args.check:
            print(f"spec ok: {len(spec)} licence(s) to seed")
            return 0
        if not args.no_wait:
            wait_for_engine(args.url)
        seeder = Seeder(args.url, args.admin_key)
        licenses = seed(seeder, spec)
        write_env_file(args.env_out, licenses)
    except SeedError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyError as exc:
        print(f"error: the spec is missing a required field: {exc}", file=sys.stderr)
        return 1
    finally:
        if seeder is not None:
            seeder.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
