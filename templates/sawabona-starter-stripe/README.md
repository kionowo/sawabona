# Sawabona Stripe Starter Template

This is a starter template for integrating the Stripe payment provider with sawabona-core.

## Quick Start

1. **Copy the template**, from the root of the Sawabona repository. The
   command points the copy's dependencies at your checkout; the payment crates
   are not on a registry, so a plain `cp -r` elsewhere would not build
   (`cargo run -p sawabona-cli --` stands in for `sawabona`):
   ```bash
   sawabona init provider --provider stripe --output ../my-stripe-integration
   cd ../my-stripe-integration
   ```

2. **Configure your environment:**
   ```bash
   cp .env.example .env
   # Edit .env and add your Stripe API keys
   ```

3. **Run the example:**
   ```bash
   cargo run --bin stripe-example
   ```

## What running it does

With only `STRIPE_API_KEY` set, it registers the provider, prints what
Stripe can collect, and calls Stripe once to prove the key works. Then it stops
and says why.

It goes further only if you also set `STRIPE_CUSTOMER_ID` and `STRIPE_PRICE_ID`
in `.env`. Both must name things that exist in **your** Stripe account: with
them, the template creates a real subscription and verifies it.

## Configuration

### Environment Variables

- `STRIPE_API_KEY`: Your Stripe Secret Key (from https://dashboard.stripe.com/apikeys)
- `STRIPE_WEBHOOK_SECRET`: Your Stripe Webhook Signing Secret (from https://dashboard.stripe.com/webhooks)

### Getting Your Stripe Keys

1. Go to [Stripe Dashboard](https://dashboard.stripe.com/)
2. Navigate to **Developers** → **API Keys**
3. Copy your **Secret Key** (starts with `sk_test_` or `sk_live_`)
4. For webhooks, go to **Developers** → **Webhooks** and create an endpoint
5. Copy the **Signing Secret** (starts with `whsec_`)

## Project Structure

```
sawabona-starter-stripe/
├── Cargo.toml           # Project dependencies
├── .env.example         # Example environment variables
├── README.md            # This file
└── src/
    └── main.rs          # Example usage
```

## Features

This template demonstrates:

- ✅ Registering the Stripe provider with sawabona-core
- ✅ Creating subscriptions
- ✅ Verifying payments
- ✅ Checking provider health
- ✅ Webhook signature verification
- ✅ Error handling

## Next Steps

1. **Customize the example** in `src/main.rs` for your use case
2. **Add your business logic** for handling subscriptions
3. **Implement webhook handlers** for payment events
4. **Deploy to production** with your live Stripe keys

## Documentation

- [Stripe API Documentation](https://stripe.com/docs/api)

## Support

For issues or questions:
1. Check the [Stripe API docs](https://stripe.com/docs)
2. Review the [sawabona-core examples](../../examples/)
3. Open an issue on GitHub

