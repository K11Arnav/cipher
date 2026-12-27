# Labeling notes

Both real sources are binary (`ham`/`spam`). `ham` is mapped to `legit`.

A binary `spam` message is mapped to `scam` only when all three conditions are true:

1. It contains a URL (`http`, `https`, `www`, `bit.ly`, or `tinyurl.com`).
2. It contains an urgency term: `urgent`, `immediately`, `hurry`, `expire`, `blocked`, `suspend`, or `verify`.
3. It contains a financial or credential term, including `bank`, `account`, `kyc`, `upi`, `wallet`, `loan`, `payment`, `otp`, `pin`, or `cvv`.

All other binary `spam` messages map to `spam`. This is the manual, reproducible heuristic required for binary datasets by the PRD. It intentionally does not claim that the original sources supplied three-way ground truth.
