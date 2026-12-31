# AI-assisted context-aware security test drafting

The existing deterministic generator creates a change-aware security test plan.
For optional LLM-assisted drafting, set `OPENAI_API_KEY` locally and run:

```bash
python scripts/ai_security_test_drafter.py --base <base-commit> --head <head-commit>
```

The tool sends a bounded Git diff (maximum 24,000 characters) to the configured
OpenAI model and writes a pytest source draft under `reports/`. It syntax-checks
the response and rejects several unsafe import/call patterns.

**Important:** AI-generated tests are untrusted code. The drafter never executes
them. Review the entire generated file, adapt imports and fixtures to the
application, and run only approved tests in an isolated development environment.
A syntax check is not proof that a test is correct or safe. Do not send
confidential source code to an external model unless the repository owner has
approved that data flow.
