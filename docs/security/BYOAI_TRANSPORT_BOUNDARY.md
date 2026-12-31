# BYOAI transport trust boundary

OpenVeyra treats every model and provider response as untrusted, not as a
command or an authorization. The gateway is asynchronous/advisory; no model is
in the synchronous Java request path. No model is required for Java execution.

## Controls exercised

- Sentinel authorizes each provider invocation. Banking Mode refuses external
  AI, with no automatic cloud fallback.
- At most 128 observations with positive, unique local IDs and predefined
  signal codes may be presented. All metrics (including their names) are
  removed before transport. Only trusted application code may construct the
  observations and provider configuration; these are not arbitrary prompt fields.
  The built-in transport substitutes temporary sequential IDs before sending,
  and maps the validated answer back to the original local IDs.
- Local providers must be literal IPv4 or IPv6 loopback HTTP addresses on the
  catalog API path and configured port, with no brokered API key. External
  providers require fixed catalog HTTPS origins and scoped vault credentials.
  Custom OpenAI-compatible, Azure and Bedrock resource-specific configurations
  remain denied until dedicated endpoint and authentication controls exist.
- The built-in transport does not use proxies or follow redirects. External
  DNS results are checked for nonpublic addresses at the gateway and again
  at the transport, with standard TLS hostname verification. This does not
  pin DNS to the eventual socket, so it is not a complete DNS-rebinding defense.
- The response body is capped at 64 KiB during streaming. The request/response
  deadline covers headers and body, including stalled chunked responses (up
  to 10 seconds); pre-request DNS resolution is not covered by this deadline.
  A bounded token limit is sent to the provider but is not itself a guaranteed
  billing cap. The gateway does not expose vault keys to arbitrary transports.
- Output is only an exact permutation of the original observation IDs.
  Unexpected fields, duplicate/unknown IDs, malformed IDs, oversized content,
  errors and timeouts cannot result in executable instructions. The deterministic
  original ordering remains available.

The local mock HTTP tests exercise response validation, traffic redaction,
redirect rejection, response caps and stalled body cancellation. They are not
a live model certification or a complete agent sandbox. The Java transport SPI
is for trusted platform integration, not a means to execute untrusted extensions
in-process. Users should run untrusted agents only in the verified sandbox with
Sentinel capabilities, never with raw Java access to the Vault or transport.

## Remaining provider work

Fixed-origin wire codecs now generate non-streaming OpenAI-compatible chat,
Anthropic Messages and Ollama chat requests. They send only a fixed instruction
and allowlisted signal data, with no callable tools. Bounded JSON decoding rejects
duplicate keys, trailing JSON, excess nesting, incomplete messages, tool calls,
refusals and anything other than a single valid ordering. Mock fixtures exercise
the three envelope types, including the compatible catalog entries. Provider
catalog status explicitly distinguishes codec availability from configuration and
live qualification; the Studio does not claim a provider is configured.

A catalog entry or fixture is not live integration evidence. Admin-only
configuration and credential provisioning, resource-specific endpoint policies,
connection-pinning, concurrency and billing budgets, and live provider /
air-gapped qualification remain. A loopback model service could independently
make network requests; its own offline isolation must be verified. No external
model credentials are needed for the tests.
