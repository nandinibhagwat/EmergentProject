# leaky-shop (deliberately insecure benchmark app)

A tiny shop with the mistakes AI-generated apps commonly ship with: a committed
`.env`, a hard-coded token secret, SQL built from user input, plain-text
passwords, open admin and order APIs, an unsigned payment webhook, a Supabase
table with no row-level security, and `dangerouslySetInnerHTML`.

**Do not deploy it.** All credentials in it are fake. `expected.json` lists the
issues Shipgate must find; `examples/evaluate.py` measures precision and recall.
