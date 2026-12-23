# Sawabona PayPal Starter Template

This is a starter template for integrating the PayPal payment provider with sawabona-core.

## Quick Start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider paypal --output ../my-paypal-integration
   cd ../my-paypal-integration
   ```

2. **Configure your environment:**
   ```bash
   cp .env.example .env
   # Edit .env and add your PayPal API keys
   ```

3. **Run the example:**
   ```bash
   cargo run --bin paypal-example
   ```

## What running it does

With only `PAYPAL_API_KEY` set, it registers the provider, prints what
PayPal can collect, and calls PayPal once to prove the key works. Then it stops
and says why.

It goes further only if you also set `PAYPAL_CUSTOMER_CODE` and `PAYPAL_PLAN_CODE`
in `.env`. Both must name things that exist in **your** PayPal account: with
them, the template creates a real subscription and verifies it.

## Configuration

### Environment Variables

- `PAYPAL_API_KEY`: Your PayPal API Key
- `PAYPAL_WEBHOOK_SECRET`: Your PayPal Webhook Signing Secret

### Getting Your PayPal Keys

1. Go to the [PayPal Developer Dashboard](https://developer.paypal.com/dashboard/)
2. Open **Apps & Credentials** and create or select a REST app
3. Copy its credentials
4. For webhooks, add your endpoint to the app and note its webhook id

## Project Structure

```
sawabona-starter-paypal/
├── Cargo.toml           # Project dependencies
├── .env.example         # Example environment variables
├── README.md            # This file
└── src/
    └── main.rs          # Example usage
```

## Features

This template demonstrates:

- ✅ Registering the PayPal provider with sawabona-core
- ✅ Creating subscriptions
- ✅ Verifying payments
- ✅ Checking provider health
- ✅ Webhook signature verification
- ✅ Error handling

## Next Steps

1. **Customize the example** in `src/main.rs` for your use case
2. **Add your business logic** for handling subscriptions
3. **Implement webhook handlers** for payment events
4. **Deploy to production** with your live PayPal keys

## Documentation

- [PayPal API Documentation](https://developer.paypal.com/api/rest/)

## Support

For issues or questions:
1. Check the [PayPal API docs](https://developer.paypal.com/api/rest/)
2. Review the [sawabona-core examples](../../examples/)
3. Open an issue on GitHub

