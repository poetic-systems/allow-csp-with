# Proposal: Capability-Based CSP Embedded Enforcement (`Allow-CSP-With`)

## 1. Executive Summary

The W3C **Content Security Policy: Embedded Enforcement**
specification—significantly modernized in its 2026 Working Drafts—enables an
embedder to impose a maximum security ceiling on an `<iframe>` via the `csp`
attribute. Currently, an embedded resource accepts this ceiling either
implicitly (by returning a `Content-Security-Policy` that subsumes the required
policy) or explicitly via `Allow-CSP-From`.

While effective for dynamic applications, this model leaves a gap for **static,
CDN-hosted, and high-assurance orchestration components** (such as payment,
WebAuthn, or Federated Identity/Consent workflows):

1. **Unilateral Restriction Risk:** An embedder can impose a policy that
   satisfies subsumption on paper while silently stripping cryptographic hashes,
   endpoints, or sandbox flags the widget requires to operate safely.
2. **Operational Friction for Static/CDN Assets:** Relying on `Sec-Required-CSP`
   for dynamic policy negotiation requires server-side request inspection, which
   is incompatible with immutable object storage and edge caches.
3. **Subsumption Implementation Barrier:** The complexity of policy-to-policy
   subsumption and lossy policy-intersection synthesis has historically deterred
   non-Chromium browser vendors from implementing the specification.
4. **Orchestration & Consent Gap:** Current models lack a "negotiated sandbox"
   mechanism. This is critical for high-assurance workflows (e.g.,
   healthcare/legal) where an Identity Provider (IdP) must vouch for a user's
   identity without gaining visibility into the specific clinical scope or
   duration being authorized (the "Blind IdP" requirement). This requires a
   bilateral agreement between the IdP and the embedder to guarantee both the
   integrity of the signing environment and the privacy of the consent intent.

This proposal introduces an **additive capability-based admission header,
`Allow-CSP-With`**, alongside a **Client-Side Dual-Track Admission Model** and a
**Modular Conformance Strategy**. By allowing an embedded resource to declare a
static **Minimum Capability Set ($`\text{MCS}_{child}`$)**—verified
deterministically by the user agent against each ancestor's required ceiling—we
enable bilateral contract enforcement without server-side parsing, policy
synthesis, or mandatory subsumption.

---

## 2. Motivation & Design Goals

### 2.1 Context & Lessons from Prior Work

This proposal builds directly on several lessons documented across the
specification's history and related browser vendor discussions:

- **Removal of Same-Origin Blanket Enforcement (`w3c/webappsec-cspee#28`):**
  Earlier drafts automatically applied `<iframe csp="...">` to same-origin
  frames without explicit child acknowledgment, until security reviews showed
  that unilateral restriction could be abused to selectively disable scripts
  inside embedded frames. Requiring explicit bilateral admission
  (`Allow-CSP-With` or `Allow-CSP-From`) extends that same fail-closed principle
  across all origins.
- **Vendor Feedback on Subsumption Complexity (`mozilla/standards-positions#326`
  & `#327`):** Standards discussions around CSPEE and Document Policy
  highlighted that requiring user agents to parse and evaluate arbitrary
  policy-to-policy subsumption creates high implementation complexity and
  maintenance risk. Restricting `Allow-CSP-With` to deterministic hashes,
  concrete URLs, and closed-set sandbox tokens avoids that complexity.
- **2026 Working Draft Policy-Container Alignment:** The 2026 Working Draft
  updates refactored CSPEE around modern HTML policy containers and resolved
  several subsumption and nonce-collision edge cases—demonstrating the value of
  evaluating uncollapsed policy lists natively in the user agent.

### 2.2 Core Design Goals

Building on the policy-container architecture established in the 2026 W3C
Working Drafts, this proposal targets four goals:

1. **Bilateral Contract Enforcement:** Pair the embedder's **maximum capability
   ceiling** (`<iframe csp="...">`) with the embedded resource's **minimum
   capability floor** (`Allow-CSP-With`), ensuring neither party compromises the
   other's security invariants.
2. **Deterministic Client-Side Evaluation:** Replace complex policy-to-policy
   subsumption and lossy policy-list intersection with deterministic checks
   against an uncollapsed chain of ancestor policies.
3. **Zero-Logic CDN Compatibility:** Allow static and CDN-delivered resources to
   participate in high-assurance embedding using immutable response headers,
   without inspecting `Sec-Required-CSP` or fragmenting cache keys.
4. **Cross-Vendor Adoption & Backwards Compatibility:** Provide a clean,
   subsumption-free conformance profile for Gecko and WebKit while preserving
   full backwards compatibility with Chromium's existing implementation.

### 2.3 High-Assurance Orchestration: The "Negotiated Sandbox"

Beyond static asset delivery or ad-network confinement, `Allow-CSP-With`
provides a foundational primitive for **high-assurance multi-party
orchestration**, such as **federated identity and blind consent** in healthcare
and financial networks.

In large federated ecosystems—such as healthcare networks working to eliminate
the requirement that users log in and sign consent screens at hundreds of
individual providers when trying to collect their own records—relying parties
increasingly depend on verified network identity (e.g., IAL2) while lacking a
standardized mechanism for users to sign portable, network-trusted
authorizations in a verifiable browser environment. In this architecture,
**hundreds or thousands of downstream Relying Parties (RPs)** rely on signed
user authorizations, a dedicated **Consent Management Portal** helps the user
manage those authorizations across the network, and an **Identity Provider
(IdP)** acts as a cryptographic witness to the user's identity and signing key
pair. Crucially, the IdP must remain **blind to the sensitive authorization
payload** (e.g., which RP is being authorized, clinical scopes, or financial
terms), yet still know that the authorization was signed inside a trustworthy,
untampered execution environment.

Consider a **nested three-frame topology**
(`Consent Management Portal → IdP Witness Frame → Consent/Signing Grandchild`):

1. **Active Child Enforcement
   (`Consent Management Portal → IdP Witness Frame`):** The IdP frame is an
   active policy participant—it enforces its own strict
   `Content-Security-Policy`, delivers verified authentication and key-vouching
   assets, and embeds a **Consent/Signing Grandchild** (hosted on the Consent
   Management Portal's origin) with a strict `<iframe csp="...">` ceiling
   ($P_2$).
2. **Blindness via Origin & Network Isolation:** Because the Consent/Signing
   Grandchild runs on the Consent Management Portal's origin rather than the
   IdP's, the portal can render sensitive authorization details and target-RP
   selections directly to the user without exposing them to the IdP. Meanwhile,
   both the Consent Management Portal ($P_1$) and the IdP Witness Frame ($P_2$)
   use `<iframe csp="...">` ceilings to lock down the grandchild's script
   execution and network egress (`connect-src`, `form-action`), ensuring neither
   party can exfiltrate data or tamper with the signing flow.
3. **Federation Scale via `Allow-CSP-With`:** Because a federated network spans
   many IdPs and Consent Management Portals—each requiring flexible
   UI/UX—maintaining static $N \times M$ origin allowlists in `Allow-CSP-From`
   is operationally brittle. Instead, the grandchild declares its **Minimum
   Capability Set** (`Allow-CSP-With`: exact script integrity hashes, signing
   endpoints, and `sandbox` flags). The user agent verifies that **both** the
   Consent Management Portal's ceiling ($P_1$) and the IdP Witness Frame's
   ceiling ($P_2$) satisfy the grandchild's capability floor
   ($`\text{MCS}_{grandchild}`$).

Through this **"negotiated sandbox"**, the IdP can cryptographically witness
that an authorization was signed inside a policy-verifiable environment without
ever inspecting the authorization's content, while the Consent Management Portal
preserves UI/UX flexibility and strict user privacy—a guarantee that standalone
WebAuthn (which authenticates a key assertion rather than the surrounding
consent environment) or unilateral CSP cannot provide.

## 3. Architecture: Client-Side Dual-Track Admission

We separate iframe security into two client-side phases: **Admission Control**
(verifying a valid security envelope before execution) and **Runtime
Enforcement** (enforcing the uncollapsed list of policies during execution).

### 3.1 Policy & Chain Definitions

- **$`\mathbf{L}_{required} = [(Origin_1, P_1), (Origin_2, P_2), \dots, (Origin_n, P_n)]`$:**
  The ordered list of `(Origin, Policy)` tuples accumulated from every ancestor
  frame in the embedding chain that defines a non-empty `<iframe>` `csp`
  attribute. Ancestors without a `csp` attribute impose no capability ceiling
  and are omitted from $`\mathbf{L}_{required}`$ (framing permission remains
  governed by `frame-ancestors`). No policy-intersection synthesis is performed.
  Local schemes (e.g., `about:blank` or `<iframe srcdoc>`) are included in
  $`\mathbf{L}_{required}`$ and inherit the parent's policy container directly,
  following the November 2026 W3C draft's policy-container inheritance model.
- **$`\text{CSP}_{child}`$:** The child document's own response
  `Content-Security-Policy` header(s).
- **$`\text{MCS}_{child}`$:** The **Minimum Capability Set** declared by the child
  via `Allow-CSP-With`.
- **$`\text{AllowedOrigins}_{child}`$:** The set of origins (or `*`) authorized
  by the child via `Allow-CSP-From`.

### 3.2 Phase 1: Admission Control (The Gatekeeper)

Before rendering the embedded resource, the user agent evaluates the target
frame's response headers against every policy-contributing ancestor tuple
$`(Origin_i, P_i) \in \mathbf{L}_{required}`$:

| Headers Returned by Target Frame                                 | Admission Rule Across All $(Origin_i, P_i) \in \mathbf{L}_{required}$                                                        | Security Posture                                                                                                                                       |
| :--------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`Allow-CSP-With` only**                                        | $`\forall P_i,\ \text{Satisfies}(P_i, \text{MCS}_{child})`$                                                                    | **Open Capability Guarantee:** Any embedder is admitted, provided no ancestor strips the child's required capabilities.                                |
| **`Allow-CSP-From` only**                                        | $`\forall Origin_i,\ Origin_i \in \text{AllowedOrigins}_{child}`$                                                            | **Explicit Origin Trust:** Only vetted ancestors (or `*`) may impose policies; the child accepts their restrictions without a static capability floor. |
| **Both `Allow-CSP-With` & `Allow-CSP-From`**                     | $`\forall (Origin_i, P_i),\ \text{Satisfies}(P_i, \text{MCS}_{child}) \;\land\; Origin_i \in \text{AllowedOrigins}_{child}`$ | **Defense-in-Depth (`AND`):** Only vetted ancestors may impose policies, _and_ none of them may strip the child's required capabilities.               |
| **Neither header** (when $`\mathbf{L}_{required} \neq \emptyset`$) | _Level 2 legacy subsumption fallback (unless `csp-negotiation="client"`), else fail closed_                                  | Preserves backwards compatibility while allowing Level 1 UAs to fail closed cleanly.                                                                   |

**Parsing Constraints:** If a response contains multiple `Allow-CSP-With`
headers, the user agent **MUST** treat this as a syntax error and fail closed.

_(If $`\mathbf{L}_{required}`$ is empty, admission succeeds trivially. Whenever
`Allow-CSP-With` is present, the user agent also verifies
$`\text{Satisfies}(\text{CSP}_{child}, \text{MCS}_{child})`$ to ensure
self-consistency.)_

#### Failure Mode

If admission fails, the user agent blocks the navigation and treats the response
as a network error (opaque to the embedder to prevent cross-origin state leaks).

### 3.3 Deterministic Matching Primitives for $`\mathrm{Satisfies}(P_i, \mathrm{MCS}_{child})`$

To avoid full CSP-to-CSP subsumption complexity while respecting directive
fallback rules (e.g., `default-src`), `Allow-CSP-With` restricts capability
declarations to three concrete, well-defined primitives:

1. **Integrity Hashes (e.g., `script-src 'sha256-...'`,
   `style-src 'sha384-...'`):**
   - Resolved against the target directive in $P_i$ (or its standard CSP
     fallback directive, such as `default-src`, if the target directive is
     absent).
   - **Rule:** Exact hash-source token membership in the effective directive's
     source list.
2. **Concrete URLs / Origins (e.g., `connect-src https://widget.example`,
   `frame-src https://widget.example`):**
   - `Allow-CSP-With` accepts only concrete URLs/origins (wildcards and broad
     schemes are disallowed in $`\text{MCS}_{child}`$).
   - **Rule:** Evaluated using the existing CSP **"Does URL match source
     expression?"** algorithm against the effective directive's source list in
     $P_i$.
3. **Closed-Set Sandbox Flags (e.g., `sandbox allow-scripts allow-forms`):**
   - Allows the embedder to retain full `sandbox` control while letting the
     child declare the minimal sandbox tokens required for execution.
   - **Rule:** If $P_i$ includes a `sandbox` directive, every token declared in
     $`\text{MCS}_{child}`$'s `sandbox` list must be present in $`P_i`$'s `sandbox`
     directive.

### 3.4 Phase 2: Runtime Enforcement & Sub-frame Inheritance

- **Runtime Enforcement:** Once admitted, all policies $`P_1 \dots P_n`$ from
  $`\mathbf{L}_{required}`$ are appended directly to the child's policy container
  alongside $`\text{CSP}_{child}`$. Native multi-policy enforcement guarantees
  that every resource load satisfies all policies without policy-merging math.
- **Nested Sub-frames:** When a frame at $`Origin_{n+1}`$ embeds a nested
  `<iframe>` with a non-empty `csp` attribute ($`P_{n+1}`$), the user agent
  appends $`(Origin_{n+1}, P_{n+1})`$ to $`\mathbf{L}_{required}`$. The nested frame
  independently evaluates its own `Allow-CSP-With` and `Allow-CSP-From` headers
  against the full chain.

---

## 4. Principle of Semantic Integrity

To prevent cross-origin specification errors (such as the nonce collisions
addressed in the 2026 Working Drafts):

1. **Cross-Origin `<iframe csp="...">` Nonce Ban:** A `nonce-` source expression
   in an `<iframe>` `csp` attribute targeting a cross-origin URL is a semantic
   error (an embedder cannot coordinate a per-request nonce with an independent
   origin) and **MUST** cause the frame to fail closed. _(Child documents remain
   free to use dynamic nonces in their own `Content-Security-Policy` response
   headers.)_
2. **Deterministic `Allow-CSP-With` Tokens:** `Allow-CSP-With` **MUST** contain
   only cryptographic hashes, concrete URLs, and closed-set `sandbox` flags.
   Dynamic or unsafe tokens (`nonce-`, `'unsafe-inline'`, `'unsafe-eval'`, `*`)
   are syntax errors in `Allow-CSP-With` and cause admission to fail closed.

   - **Design Note on Dynamic Keywords (e.g., `'strict-dynamic'`):** The
     exclusion of dynamic keywords from `Allow-CSP-With` is a deliberate design
     choice to preserve the **Deterministic Matching** guarantee. Including such
     keywords would require the user agent to compute an "effective policy" (the
     policy resulting from the application of `strict-dynamic` rules) before
     performing the membership check, which re-introduces the complexity of the
     subsumption algorithm. This exclusion does not limit the use of dynamic
     policies:
     - **Parental Ceiling:** If an embedder's `csp` attribute includes
       `'strict-dynamic'`, the child's `Allow-CSP-With` only needs to confirm
       that the required static primitives (e.g., a hash) are present. The
       parent's dynamic logic will be correctly applied during runtime
       enforcement.
     - **Child Policy:** A child document can still use `'strict-dynamic'` in
       its own `Content-Security-Policy` response. Admission only requires that
       the embedder's ceiling satisfies the child's declared _minimum static
       capabilities_.

---

## 5. Security Considerations

- **Transitive Policy Injection Protection:** Requiring all policy-contributing
  ancestors in $`\mathbf{L}_{required}`$ to satisfy `Allow-CSP-From` (when used)
  prevents an untrusted outer frame (`evil.example`) from wrapping a trusted
  aggregator (`aggregator.example`) with `<iframe csp="script-src 'none'">` to
  disable integrity or fraud-detection scripts in a nested widget.
- **Mitigating `Sec-Required-CSP` Overhead & XS-Leaks:** Because
  `Allow-CSP-With` and `Allow-CSP-From` are evaluated purely client-side, user
  agents do not need to transmit `Sec-Required-CSP` when client-only negotiation
  is selected (`csp-negotiation="client"`) or on Level 1 user agents—eliminating
  concerns with header-length, XS-Leak side channels, and CDN cache
  fragmentation.
- **Self-Consistency Check:** Requiring
  $`\text{Satisfies}(\text{CSP}_{child}, \text{MCS}_{child})`$ ensures that a
  widget's own response CSP does not contradict the minimum capabilities it
  demands from embedders, catching misconfigurations deterministically at load
  time.

---

## 6. Adoption & Implementation Pathways

A central challenge for **CSP: Embedded Enforcement** is bridging the gap
between an incumbent implementation (e.g., Chromium, which has shipped
`Sec-Required-CSP` and subsumption for years) and other browser engines (e.g.,
Gecko and WebKit), which have historically avoided the specification due to the
complexity and implementation fragility of policy-to-policy subsumption.

To maximize cross-vendor adoption without breaking existing deployments, we
propose a **Modular Conformance Profile** approach.

### 6.1 Evaluated Pathways

| Pathway                                                     | Mechanism                                                                                                                                                                                                                                                                | Assessment                                                                                                                                                                  |
| :---------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1. Modular Conformance Profiles + Opt-Out (Recommended)** | Reuses `<iframe csp="...">`. Elevates explicit admission (`Allow-CSP-With` / `Allow-CSP-From`) to the **Core Profile** requiring zero subsumption. Retains `Sec-Required-CSP` + subsumption as an optional legacy fallback, suppressible via `csp-negotiation="client"`. | **Highest viability.** Preserves backwards compatibility for existing implementations while removing the subsumption barrier for new engine support.                        |
| **2. Competing Attribute (`<iframe csp-with="...">`)**      | Introduces a parallel `<iframe>` attribute that enforces bilateral capability rules without sending `Sec-Required-CSP`, leaving `<iframe csp="...">` untouched.                                                                                                          | **Low viability.** Fragments the HTML `<iframe>` surface area, complicates policy inheritance when attributes mix, and forces authors to manage two overlapping primitives. |
| **3. Dedicated Frame Element (`<isolated-frame>`)**         | Defines a new HTML embedding element with client-side bilateral enforcement as its default contract.                                                                                                                                                                     | **Very low viability.** Incurs massive HTML, DOM, accessibility, and navigation specification overhead for a problem solvable within `<iframe>`.                            |
| **4. Breaking Replacement**                                 | Removes `Sec-Required-CSP` and implicit subsumption from the specification outright.                                                                                                                                                                                     | **Unviable.** Breaks existing production deployments and conflicts with W3C backwards-compatibility principles.                                                             |

---

### 6.2 Recommended Strategy: Two-Tier Conformance & Header Opt-Out

Under the recommended pathway, the specification is modularized into two clean
conformance levels within the existing `<iframe csp="...">` syntax:

#### Level 1: Core Explicit Admission (Required for All Implementing UAs)

- **Scope:** Implements `(Origin, Policy)` chain accumulation, `Allow-CSP-With`
  set-membership checks, `Allow-CSP-From` transitive origin checks, and native
  multi-policy container enforcement.
- **Zero Subsumption Burden:** User agents implementing Level 1 **do not** need
  to implement policy-to-policy subsumption or policy-intersection synthesis. If
  a frame loads with a non-empty $`\mathbf{L}_{required}`$ and returns neither
  `Allow-CSP-With` nor `Allow-CSP-From`, Level 1 user agents simply fail closed.
- **Vendor Benefit:** Provides Gecko and WebKit a self-contained,
  low-complexity, and highly performant path to ship `<iframe csp="...">` with
  strong bilateral guarantees.

#### Level 2: Legacy Implicit Subsumption (Optional / Transitional)

- **Scope:** Retains `Sec-Required-CSP` transmission and implicit response-CSP
  subsumption when a child omits both explicit admission headers.
- **Vendor Benefit:** Allows existing implementations to adopt `Allow-CSP-With`
  incrementally with zero regressions for sites relying on implicit subsumption.

#### Suppressing `Sec-Required-CSP` (`csp-negotiation="client"`)

To let performance- and privacy-sensitive embedders eliminate `Sec-Required-CSP`
overhead immediately—even on user agents that implement Level 2—embedders may
signal client-only admission on the `<iframe>`:

```html
<iframe src="https://widget.example"
  csp="script-src 'sha256-abc...'; connect-src https://widget.example"
  csp-negotiation="client"></iframe>
```

- **When `csp-negotiation="client"` is present:**
  1. The user agent **MUST NOT** send the `Sec-Required-CSP` HTTP request header
     (eliminating header bloat, XS-Leak probing vectors, and CDN cache
     fragmentation).
  2. The user agent **MUST** evaluate admission strictly via Level 1
     (`Allow-CSP-With` and/or `Allow-CSP-From`), disabling Level 2 implicit
     subsumption fallback.
- **Cache Revalidation Optimization:** When a user agent caches a response
  containing `Allow-CSP-With` (keyed by standard Fetch network partition keys),
  subsequent conditional revalidation requests for that entry **MAY** omit
  `Sec-Required-CSP` automatically.

---

## Appendix A: HTTP Wire Examples

### Example 1: Static CDN High-Assurance Widget (Allow-CSP-With + Header Opt-Out)

A merchant site (https://shop.example) embeds a versioned payment button hosted
on an immutable CDN (https://pay.example), suppressing Sec-Required-CSP.

1. **Embedder Markup (https://shop.example):**

```html
<iframe src="https://pay.example"
  csp="default-src 'none'; script-src 'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'; connect-src https://pay.example; sandbox allow-scripts allow-forms"
  csp-negotiation="client"></iframe>
```

2. **Browser HTTP Request (No Sec-Required-CSP sent; clean CDN cache key):**

```http
GET /v2/button.html HTTP/1.1
Host: pay.example
Sec-Fetch-Dest: iframe
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: cross-site
```

3. **Static CDN Response:**

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Cache-Control: public, max-age=31536000, immutable
Allow-CSP-With: script-src 'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'; connect-src https://pay.example; sandbox allow-scripts allow-forms
Content-Security-Policy: default-src 'none'; script-src 'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'; connect-src https://pay.example
```

4. **Client-Side Evaluation:**

- $`\mathbf{L}_{required} = [(\texttt{https://shop.example}, P_1)]`$.
- Hash 'sha256-9f86d081...' is present in $P_1$'s script-src and
  $`\text{CSP}_{child}`$'s script-src.
- URL https://pay.example matches $P_1$'s connect-src (https://pay.example) and
  $`\text{CSP}_{child}`$'s connect-src.
- Sandbox tokens allow-scripts and allow-forms are present in $P_1$'s sandbox.
- **Result:** Admitted. Both $P_1$ and $`\text{CSP}_{child}`$ are enforced in the
  frame's policy container.

### Example 2: Defense-in-Depth (AND Composition) Blocking an Untrusted Outer Frame

A high-assurance identity widget (https://id.example) requires both explicit
ancestor origin approval (Allow-CSP-From) and its minimum capability floor
(Allow-CSP-With).

1. **Attack / Misconfiguration Topology:**
   - Top frame `https://evil.example` embeds `https://partner.example` with
     `csp="script-src 'sha256-validHash...'".`
   - Middle frame `https://partner.example` embeds `https://id.example` with
     `csp="script-src 'sha256-validHash...'".`

2. **Target Widget Response (https://id.example):**

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Allow-CSP-From: https://partner.example
Allow-CSP-With: script-src 'sha256-validHash...'
Content-Security-Policy: default-src 'none'; script-src 'sha256-validHash...'
```

3. **Client-Side Evaluation:**

- $`\mathbf{L}_{required} = [(\texttt{https://evil.example}, P_1), (\texttt{https://partner.example}, P_2)]`$.
- Both `Allow-CSP-With` and `Allow-CSP-From` are present, activating AND mode
  across all tuples in $`\mathbf{L}_{required}`$:
  - **Tuple 2 (https://partner.example):** Passes `Allow-CSP-With` and passes
    `Allow-CSP-From`.
  - **Tuple 1 (https://evil.example):** Passes `Allow-CSP-With`, but fails
    `Allow-CSP-From` (`https://evil.example` $`\notin`$ `AllowedOrigins`).
- **Result:** Blocked (Fail Closed). The browser aborts rendering and surfaces
  an opaque network error, preventing `https://evil.example` from framing or
  imposing policies on the widget.

### Example 3: Cross-Origin Nonce Semantic Rejection

An embedder attempts to pass a dynamic `nonce-` in a cross-origin
`<iframe csp="...">` attribute:

```html
<iframe src="https://widget.example"
  csp="script-src 'nonce-r4nd0mT0k3n'"></iframe>
```

- **Client-Side Evaluation:** Because `https://widget.example` is cross-origin
  to the embedder and `csp` contains a `nonce-` source expression, the browser
  immediately rejects the policy as a semantic error before network navigation
  completes.
- **Result:** Blocked (Fail Closed).
