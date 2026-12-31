# RemoteNovaDesk RFCs (Request for Comments)

Significant protocol, cryptographic, wire-format, security-boundary, or cross-platform architectural changes MUST go through an RFC before implementation merges to `main`.

## Lifecycle

1. **Draft** — Copy [0000-template.md](0000-template.md) to `XXXX-short-title.md` and open a PR with label `rfc`.
2. **Review** — Gather community feedback, security review, and clean-room/license verification.
3. **Accepted** — Maintainers approve and merge; implementation issues are linked.
4. **Implemented** — Feature ships and RFC links to its PRs/tests.
5. **Superseded / Rejected** — Retained for historical rationale.

## Planned Phase 1 RFCs
- `RFC 0001` — Signaling Wire Protocol & Noise/SIGMA Handshake Vectors (`rnova-proto` / `rnova-crypto`)
- `RFC 0002` — Canonical CBOR `COSE_Sign1` Delegated Certificates & CRL Anti-Rollback Format
- `RFC 0003` — Input Framing Protocol (`input-rt` + `control`, Scancode/HID & `AltGr` Rules)
- `RFC 0004` — Split-Chroma 4:2:0 Packing Layout & Fragment Shader Specification
