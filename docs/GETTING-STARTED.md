# Getting started

Issue and validate your first licence. No payment, payment-provider account or
commercial licence is needed for this local example.

## Choose your path

- **Hosted Sawabona:** [choose a plan](https://sawabona.dev/#pricing), then
  [sign in to your vendor console](https://account.sawabona.dev/). Create a
  product and its plans, connect an eligible payment provider when you are ready
  to sell, and integrate your application with an [SDK](SDKS.md).
- **Self-hosted development:** follow the three steps below to try the engine
  locally before connecting payments.

## 1. Start a local engine

Prerequisites: Git, Rust (using rustup), Docker, and Python 3.12–3.14.
The commands use a Bash-compatible shell (Linux, macOS or WSL).

```bash
git clone --branch v0.2.0 https://github.com/kionowo/sawabona.git
cd sawabona
docker run -d --name sawabona-quickstart -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=sawabona postgres:16-alpine

# Wait until PostgreSQL reports it is accepting connections.
until docker exec sawabona-quickstart pg_isready -U postgres -d sawabona; do sleep 1; done

SAWABONA_SERVER__ENVIRONMENT=development \
SAWABONA_DATABASE__URL='postgresql://postgres:postgres@127.0.0.1:55432/sawabona?sslmode=disable' \
  cargo run -p sawabona-api
```

The first build downloads and compiles dependencies. Database migrations run
automatically. Wait for the engine on
[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health) to report healthy (version `0.2.0`).
Keep this terminal open.

## 2. Install the SDK and run the example

In a second terminal, from the same checkout:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install sawabona-sdk==0.1.0
python examples/quickstart.py
```

Expected output:

```text
Licence validated successfully.
Product: demo…
Licence ID: …
```

The example creates a product and a plan, issues a licence, then calls the
published Python SDK to complete the geometric-proof validation. It uses
a different demo product each time. It does not configure or call a payment
provider. The script is [available in the repository](https://github.com/kionowo/sawabona/blob/v0.2.0/examples/quickstart.py).

## 3. Integrate your own application

The SDK performs the proof challenge and response automatically:

```python
from sawabona_sdk import LicenseClient

with LicenseClient("https://api.sawabona.dev", licence_key, product_slug) as client:
    result = client.validate()
    print(result.is_valid())
```

Use the licence key issued for your own product, and your product slug.
For a self-hosted production engine, configure signed entitlements and pin its
public key as described in [SDK trust and production](SDKS.md#trust-and-production).

**Local development only:** the example's fixture operator key, plain loopback
HTTP and unsigned validation opt-in are not production credentials or settings.
The SDK requires signed answers by default. To stop the local trial, press
Ctrl+C in the engine terminal and run `docker stop sawabona-quickstart`.
The stopped container retains your trial data.

## Next steps

- [SDK installation and examples for all nine languages](SDKS.md)
- [Selling with Sawabona](guides/ISV-ONBOARDING.md)
- [Licence management and offline tokens](guides/LICENSE-SERVICE-GUIDE.md)
- [Production deployment checklist](security/PRODUCTION-SECURITY-CHECKLIST.md)
