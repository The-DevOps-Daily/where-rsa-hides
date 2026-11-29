# Summary of public-2026-11-29-v0.1.1

## tls-web.json
- handshakes: 20, hybrid PQ negotiated: 13, supported but not preferred: 0, none: 6, errors: 1
- PQ: google.com, youtube.com, facebook.com, instagram.com, microsoft.com, apple.com, cloudflare.com, linkedin.com, x.com, reddit.com, openai.com, paypal.com, salesforce.com
- not preferred: -
- none: wikipedia.org, amazon.com, github.com, netflix.com, stripe.com, yahoo.com
- errors: bing.com
- leaf keys: {'ECDSA P-256 256': 13, 'RSA 2048': 7}

## tls-smtp-submission.json
- handshakes: 6, hybrid PQ negotiated: 3, supported but not preferred: 0, none: 2, errors: 1
- PQ: smtp.gmail.com:587, smtp.sendgrid.net:587, smtp.mailgun.org:587
- not preferred: -
- none: email-smtp.us-east-1.amazonaws.com:587, smtp.postmarkapp.com:587
- errors: smtp.office365.com:587
- leaf keys: {'ECDSA P-256 256': 1, 'RSA 2048': 5}

## tls-smtp-mx.json
- handshakes: 3, hybrid PQ negotiated: 2, supported but not preferred: 0, none: 0, errors: 1
- PQ: gmail-smtp-in.l.google.com:25, mta5.am0.yahoodns.net:25
- not preferred: -
- none: -
- errors: outlook-com.olc.protection.outlook.com:25
- leaf keys: {'ECDSA P-256 256': 1, 'RSA 2048': 2}

## ssh.json
- github.com: ssh-version 9f8779a8  info
- github.com: ssh-kex mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com  ok
- github.com: ssh-hostkey ssh-rsa  medium
- github.com: ssh-hostkey ssh-ed25519 256 info
- github.com: ssh-hostkey ecdsa-sha2-nistp256 256 info
- github.com: ssh-hostkey ssh-rsa 3072 low
- gitlab.com: ssh-version GitLab-SSHD  info
- gitlab.com: ssh-kex mlkem768x25519-sha256  ok
- gitlab.com: ssh-hostkey ssh-rsa  medium
- gitlab.com: ssh-hostkey ssh-dss 1024 high
- gitlab.com: ssh-hostkey ssh-ed25519 256 info
- gitlab.com: ssh-hostkey ecdsa-sha2-nistp256 256 info
- gitlab.com: ssh-hostkey ssh-rsa 2048 low
- bitbucket.org: ssh-version conker_e3ca1652a3-17461 a61121f0351d  info
- bitbucket.org: ssh-kex mlkem768x25519-sha256  ok
- bitbucket.org: ssh-hostkey ssh-rsa  medium
- bitbucket.org: ssh-hostkey ssh-ed25519 256 info
- bitbucket.org: ssh-hostkey ecdsa-sha2-nistp256 256 info
- bitbucket.org: ssh-hostkey ssh-rsa 3072 low
- ssh.dev.azure.com: ssh-version SSHBlackbox.10  info
- ssh.dev.azure.com: ssh-kex none post-quantum  medium
- ssh.dev.azure.com: ssh-hostkey ssh-rsa 2048 low

## dkim.json
- keys found: 50 {'rsa 1024': 28, 'rsa 2048': 22}
- revoked selectors (empty p=): 3
- domains with a key found: 12; with Ed25519: 0
- microsoft.com: selector2=rsa1024
- github.com: selector1=rsa1024, google=rsa2048, k1=rsa1024, k2=rsa2048, k3=rsa2048, s1=rsa2048, s2=rsa2048, zendesk1=rsa2048, zendesk2=rsa2048, cm=rsa1024
- cloudflare.com: k1=rsa1024, s1=rsa2048, mandrill=rsa1024
- apple.com: selector1=rsa1024, selector2=rsa1024
- stripe.com: google=rsa1024, s1=rsa1024, s2=rsa1024, mandrill=rsa1024, zendesk1=rsa2048, zendesk2=rsa2048, cm=rsa1024, mg=rsa1024
- paypal.com: s1=rsa2048, s2=rsa1024
- salesforce.com: google=rsa1024, s1=rsa2048, s2=rsa1024, mandrill=rsa1024
- linkedin.com: google=rsa1024
- netflix.com: google=rsa1024, k1=rsa1024, zendesk1=rsa2048, zendesk2=rsa2048, cm=rsa1024
- mailchimp.com: google=rsa1024, k1=rsa1024, k2=rsa2048, k3=rsa2048, mandrill=rsa1024, zendesk1=rsa2048, zendesk2=rsa2048
- shopify.com: mail=rsa1024, google=rsa1024, resend=rsa1024, zendesk1=rsa2048, zendesk2=rsa2048
- slack.com: zendesk1=rsa2048, zendesk2=rsa2048

## jwks.json
- accounts.google.com: 2 x RSA 2048 low
- appleid.apple.com: 3 x RSA 2048 low
- gitlab.com: 2 x RSA 2048 low
- gitlab.com: 1 x RSA 4096 low
- login.microsoftonline.com: 8 x RSA 2048 low
- login.salesforce.com: 3 x RSA 4096 low
- slack.com: 1 x RSA 2048 low
- token.actions.githubusercontent.com: 4 x RSA 2048 low
- www.facebook.com: 2 x RSA 2048 low
