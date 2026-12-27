import type { SampleEmail } from "../types.ts";

export const MAX_EMAIL_LENGTH = 15000;

export const SAMPLE_EMAILS: SampleEmail[] = [
  {
    key: "bank",
    label: "Fake Bank Scam",
    senderHint: "support@fake-bank-alert.example",
    content: `From: Security Alert <support@fake-bank-alert.example>
Reply-To: verify-now@fake-bank-alert.example
Subject: URGENT: Your account has been locked — Reset password immediately

Dear Customer,

We detected unauthorized login attempts on your online banking profile. Your account will be permanently suspended within 2 hours unless you verify your identity right now.

Click here to reset your password immediately:
http://fake-bank-alert.example/verify-login

Failure to confirm your password and 4-digit PIN today will result in frozen funds.

Sincerely,
Account Security Team`,
  },
  {
    key: "delivery",
    label: "Fake Delivery Fee",
    senderHint: "alerts@parcel-verify.example",
    content: `From: Parcel Dispatch <alerts@parcel-verify.example>
Subject: Action Required: Unpaid customs & delivery fee ($2.95) for package #PG-88412

Hello,

Your package could not be delivered today due to an unpaid $2.95 redelivery fee. Parcels unclaimed within 24 hours will be returned to the sender.

Pay the small fee and confirm your home address here:
http://parcel-verify.example/pay-fee

Thank you,
Express Logistics Support`,
  },
  {
    key: "newsletter",
    label: "Safe Newsletter",
    senderHint: "news@example.org",
    content: `From: Weekly Tech Digest <news@example.org>
Subject: Weekly Tech Digest #142: Password managers & browser security updates

Hi there,

Welcome to this week's edition of the Weekly Tech Digest. Here is what we covered:
- How password managers help prevent credential reuse
- Two-factor authentication (2FA) basics for everyday accounts
- Summary of this month's browser security patches

Read the full articles on our website:
https://example.org/digest/142

You received this email because you subscribed at example.org. To update your preferences or unsubscribe, visit https://example.org/preferences.`,
  },
];
