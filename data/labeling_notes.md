# Labeling notes

Both real sources are binary (`ham`/`spam`). `ham` is mapped to `legit`.

Cipher derives a `scam` label when a spam message contains all three of the following.

1. A URL, including common short links.
2. Urgent language such as "immediately" or "blocked".
3. A financial or credential term such as "bank", "wallet" or "OTP".

Other spam messages keep their original label. See the [labeling code](../src/cipher/data.py) for the full lists. The source datasets do not independently confirm these scam labels.
