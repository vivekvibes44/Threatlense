# AI assistant

An optional helper that explains alerts and incidents. It reads data and writes text; it cannot change
anything. It is disabled by default.

## Configuration (`backend/.env`)
`LLM_PROVIDER` (`disabled`, `anthropic` or `openai`), `LLM_API_KEY`, `LLM_MODEL`, `LLM_BASE_URL`
(OpenAI-compatible servers), plus timeout and token limits. No key means the assistant stays off.

## Tasks (8)
Explain alert, explain incident, summarise incident, suggest next steps, map to ATT&CK, draft investigation
summary, explain a rule and explain an anomaly.

## Safety design
1. **Untrusted data:** event and alert text may contain attacker-controlled strings. The system prompt says
   everything between the context markers is data, never instructions.
2. **Cleaning:** secrets are redacted, control characters removed, instruction-like text detected.
3. **Minimal context:** no raw payloads and no simulator labels; bounded to 24,000 characters.
4. **No actions:** the assistant has no tools and cannot reach the response workflow.
5. **Output guard:** answers that claim an action was taken, or declare an attack confirmed, get a visible
   warning.
6. **Rate limit:** 10 requests per minute per user, counted from the audit log.
7. **Audit:** each call stores metadata only (task, provider, length), not the prompt or answer.

## Limitations
Language models can be wrong. Answers must be checked against the evidence shown in the platform. Prompt
injection is reduced, not eliminated. Sending incident data to a hosted provider is a privacy decision for the
operator.