#!/usr/bin/env bash
# Scan public targets that anyone may read: TLS handshakes, SSH banners and
# host keys, published DKIM keys and JWKS documents. Writes one JSON file per
# check under results/public-<date>/.
set -euo pipefail
BIN=${BIN:-./where-rsa-hides}
OUT=${OUT:-results/public-$(date -u +%F)}
mkdir -p "$OUT"

TLS_SITES="google.com youtube.com facebook.com instagram.com wikipedia.org amazon.com microsoft.com apple.com
github.com cloudflare.com netflix.com linkedin.com x.com reddit.com stripe.com openai.com
yahoo.com bing.com paypal.com salesforce.com"
SMTP_SUBMISSION="smtp.gmail.com:587 smtp.office365.com:587 email-smtp.us-east-1.amazonaws.com:587 smtp.sendgrid.net:587 smtp.mailgun.org:587 smtp.postmarkapp.com:587"
SMTP_MX="gmail-smtp-in.l.google.com:25 $(dig +short MX outlook.com | sort -n | head -1 | awk '{print $2}' | sed 's/\.$//'):25 $(dig +short MX yahoo.com | sort -n | head -1 | awk '{print $2}' | sed 's/\.$//'):25"
SSH_HOSTS="github.com gitlab.com bitbucket.org ssh.dev.azure.com"
DKIM_DOMAINS="google.com gmail.com microsoft.com github.com cloudflare.com apple.com amazon.com stripe.com paypal.com
salesforce.com linkedin.com netflix.com mailchimp.com shopify.com slack.com"
JWKS_URLS="https://accounts.google.com/.well-known/openid-configuration
https://login.microsoftonline.com/common/discovery/v2.0/keys
https://appleid.apple.com/auth/keys
https://token.actions.githubusercontent.com/.well-known/jwks
https://gitlab.com/oauth/discovery/keys
https://slack.com/openid/connect/keys
https://login.salesforce.com/id/keys
https://www.facebook.com/.well-known/oauth/openid/jwks/"

# shellcheck disable=SC2086
"$BIN" tls --json $TLS_SITES > "$OUT/tls-web.json" || true
"$BIN" tls --json --starttls smtp $SMTP_SUBMISSION > "$OUT/tls-smtp-submission.json" || true
"$BIN" tls --json --starttls smtp --timeout 60s $SMTP_MX > "$OUT/tls-smtp-mx.json" || true
"$BIN" ssh --json $SSH_HOSTS > "$OUT/ssh.json" || true
"$BIN" dkim --json $DKIM_DOMAINS > "$OUT/dkim.json" || true
"$BIN" jwks --json $JWKS_URLS > "$OUT/jwks.json" || true
echo "wrote $OUT"
