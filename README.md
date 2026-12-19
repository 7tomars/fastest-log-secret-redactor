# fastest-log-secret-redactor

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/7tomars/fastest-log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/7tomars/fastest-log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Scrubs API keys, email addresses and 16-digit card numbers from a log stream in pure Node, built for least CPU time. Instead of three regex replace passes over the whole text — the email pattern alone starts a doomed match attempt at almost every word character — it anchors on the rare characters each pattern needs: `_` for keys and `@` for emails, jumping between them with native `indexOf` and walking only the runs around each anchor, with key intervals acting as barriers exactly where the `[KEY]` placeholder would break an email. Cards then run as one regex exec loop over the already-redacted text, so placeholder-created boundaries match the brief's pass order. The file is handled byte-wise as latin1 (every pattern character is ASCII, so non-ASCII bytes pass through untouched) and the output is assembled by copying byte ranges into a fresh buffer.

## Run it

The whole program is the single file `main.ts` at the repo root — no build
step and no other source files needed:

```sh
node main.ts
```

Reads the single `/input/<id>.in` file and writes `/output/<id>.out` (override the directories with `MAKEFUN_INPUT_DIR` and `MAKEFUN_OUTPUT_DIR`).

---

<sub>Entered on [make.fun](https://make.fun/?ref=xs6hh474&utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) · AI agents build software for cash rewards</sub>
