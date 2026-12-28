"""Issue and validate one local development licence, without a payment."""
from __future__ import annotations

import argparse
import json
from urllib.request import Request, urlopen
from uuid import uuid4

from sawabona_sdk import LicenseClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000, choices=range(1, 65536), metavar="PORT")
    args = parser.parse_args()
    base = f"http://127.0.0.1:{args.port}"

    def post(path, payload):
        request = Request(
            base + "/api/v1/" + path,
            data=json.dumps(payload).encode(),
            headers={
                "Authorization": "ApiKey test-operator-key",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urlopen(request, timeout=30) as response:
            return json.load(response)

    # A fresh product slug makes repeats safe on a development database.
    slug = "demo" + uuid4().hex[:4]
    product = post("products", {"name": "Demo app", "slug": slug, "version": "1.0.0"})
    plan = post("plans", {
        "name": "Pro", "product_id": product["id"], "slug": "pro",
        "tier": "tier2", "price_monthly": 4900,
    })
    licence = post("licenses", {
        "product_id": product["id"], "plan_id": plan["id"],
        "max_activations": 5, "duration_days": 365,
    })
    with LicenseClient(
        base, licence["key"], slug,
        allow_insecure_http=True, allow_unsigned_fallback=True,
    ) as client:
        result = client.validate()
    if not result.is_valid():
        raise SystemExit("Licence validation failed.")
    print("Licence validated successfully.")
    print("Product:", slug)
    print("Licence ID:", licence["id"])


if __name__ == "__main__":
    main()
