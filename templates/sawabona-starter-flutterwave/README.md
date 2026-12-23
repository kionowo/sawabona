# Sawabona Flutterwave Starter Template

This is a starter template for integrating the Flutterwave payment provider with sawabona-core.

## Quick Start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider flutterwave --output ../my-flutterwave-integration
   cd ../my-flutterwave-integration
   ```

2. **Configure your environment:**
   ```bash
   cp .env.example .env
   # Edit .env and add your Flutterwave API keys
   ```

3. **Run the example:**
   ```bash
   cargo run --bin flutterwave-example
   ```

## What running it does

With only `FLUTTERWAVE_API_KEY` set, it registers the provider, prints what
Flutterwave can collect, and calls Flutterwave once to prove the key works. Then it stops
and says why.

It goes further only if you also set `FLUTTERWAVE_CUSTOMER_EMAIL` and `FLUTTERWAVE_PLAN_ID`
in `.env`. Both must name things that exist in **your** Flutterwave account: with
them, the template creates a real subscription and verifies it.

## Configuration

### Environment Variables

- `FLUTTERWAVE_API_KEY`: Your Flutterwave API Key
- `FLUTTERWAVE_WEBHOOK_SECRET`: Your Flutterwave Webhook Signing Secret

### Getting Your Flutterwave Keys

1. Go to [Flutterwave Dashboard](https://dashboard.flutterwave.com/)
2. Navigate to **Settings** → **API Keys**
3. Copy your **Secret Key**
4. For webhooks, configure your endpoint and copy the **Signing Secret**

## Project Structure

```
sawabona-starter-flutterwave/
├── Cargo.toml           # Project dependencies
├── .env.example         # Example environment variables
├── README.md            # This file
└── src/
    └── main.rs          # Example usage
```

## Features

This template demonstrates:

- ✅ Registering the Flutterwave provider with sawabona-core
- ✅ Creating subscriptions
- ✅ Verifying payments
- ✅ Checking provider health
- ✅ Webhook signature verification
- ✅ Error handling

## Next Steps

1. **Customize the example** in `src/main.rs` for your use case
2. **Add your business logic** for handling subscriptions
3. **Implement webhook handlers** for payment events
4. **Deploy to production** with your live Flutterwave keys

## Documentation

- [Flutterwave API Documentation](https://developer.flutterwave.com/)

## Support

For issues or questions:
1. Check the [Flutterwave API docs](https://developer.flutterwave.com/)
2. Review the [sawabona-core examples](../../examples/)
3. Open an issue on GitHub

