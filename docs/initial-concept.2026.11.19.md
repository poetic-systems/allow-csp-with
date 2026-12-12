# Explainer: Declarative Hash-Pinned CSP Negotiation (`Allow-CSP-With`)

## Background & History of CSP Embedded Enforcement

**CSP Embedded Enforcement** (`<iframe csp="...">`) was introduced in the W3C
Web Application Security Working Group around 2016–2017 and shipped in
Chromium-based browsers (Chrome 61+). Its goal was to let an embedding page
enforce a Content Security Policy on a cross-origin `<iframe>`—solving a
critical gap where `sandbox` attributes could restrict DOM access and popups,
but could not prevent a framed widget from making arbitrary outbound network
requests (`fetch`, `XHR`, `WebSocket`) or loading unvetted subresources.

Under the original specification:

1. The embedder specifies `<iframe csp="...">`.
2. The browser sends the requested policy via a `Sec-Required-CSP` request
   header.
3. The embedded server either returns a `Content-Security-Policy` header that
   **mathematically subsumes** `Sec-Required-CSP`, or explicitly opts in via
   `Allow-CSP-From: <origin>`.

### Why It Stalled Across Browsers

Despite solving a real security problem—enabling mutual cryptographic assurance
between an embedder and an embedded widget—Firefox (Gecko) and Safari (WebKit)
declined to implement the specification, leaving it stranded as a Chromium-only
feature for nearly a decade:

- **Subsumption Complexity:** Requiring browsers to compute whether Policy A
  mathematically subsumes Policy B at navigation time—across wildcards, schemes,
  nonces, hashes, and evolving directives (`'strict-dynamic'`, `trusted-types`,
  `wasm-unsafe-eval`)—created significant specification and implementation
  complexity.
- **The Static CDN Dilemma:** To avoid dynamic server-side parsing of
  `Sec-Required-CSP`, static CDNs had to return a blanket `Allow-CSP-From: *`
  (or `<embedder-origin>`).
- **Cross-Origin Integrity ("Lobotomized Widget" Attacks):** Returning a blanket
  `Allow-CSP-From` exposed embedded widgets to asymmetric policy injection: a
  malicious embedder could pass an `<iframe csp="...">` that permitted the
  widget's core action script while selectively blocking the widget's
  anti-fraud, rate-limiting, or frame-busting scripts.

---

## The Proposal: `Allow-CSP-With`

Instead of forcing browsers to solve static CSP subsumption or forcing static
CDNs to run dynamic request-time policy parsers, we propose a declarative,
hash-pinned response header: **`Allow-CSP-With`**.

### Mechanism

1. **Embedder declares constraints:** The host page embeds the frame with
   `<iframe csp="default-src 'none'; script-src 'self' 'sha384-EXACT_HASH'">`.
2. **Embedded origin declares required resource hashes:** Instead of dynamically
   inspecting `Sec-Required-CSP`, the embedded origin (or static CDN) serves a
   static response header listing the exact cryptographic hashes of the
   resources it requires to function safely:
   ```http
   Allow-CSP-With: https://host.example; script-src 'sha384-EXACT_HASH'
   ```
3. **Browser performs a trivial membership check:**
   - The browser verifies that the embedder's origin matches the allowed origin
     (or `*`).
   - The browser verifies that every hash listed in `Allow-CSP-With` is
     permitted by the embedder's `<iframe csp="...">` policy (a simple
     membership check, not full CSP subsumption).
   - If any required hash is blocked by `<iframe csp="...">`, the browser aborts
     navigation and refuses to load the frame.
4. **Runtime intersection:** Once loaded, the browser enforces the runtime
   intersection of the embedder's `<iframe csp="...">` and the embedded
   document's own `Content-Security-Policy`—using the exact multi-CSP
   intersection engine all browsers already implement.

### Why This Solves Both Sides' Threat Models

- **For Static CDNs & Widget Authors:** No dynamic server compute is needed to
  parse `Sec-Required-CSP`. Because the widget's critical script hashes are
  explicitly pinned in `Allow-CSP-With`, an embedder cannot silently strip
  defensive or integrity-checking scripts while letting the rest of the widget
  run.
- **For Host Pages (Embedders):** The host retains full browser-enforced
  guarantees (such as `default-src 'none'` preventing data exfiltration of
  sensitive prompts passed over `MessageChannel`) without blindly trusting a
  remote server's runtime headers.
- **For Browser Vendors:** Eliminates the need for a static CSP subset-solver
  while unlocking privacy-preserving, verifiable client-side signers,
  zero-knowledge UI prompts, and mutually untrusted plugin architectures.
