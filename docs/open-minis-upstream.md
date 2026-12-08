# Open Minis upstream ports — 2026-12-08

The `minis` branch retains its Rust runtime and three-app recovery handoff.
Upstream a-Shell code is reviewed for equivalent behaviour, not merged over
the Open Minis platform implementation.

Ported from BariStore through `be000f8` (1.3.6), with certificate and developer
image behaviour also checked against siboot `585b32a` (2.1.1):

- Keep permitted original keychain groups under the selected team while
  preserving the existing default group and the custom three-app shared groups.
- Remove missing `SinfReplicationPaths` before signing. Preserve binary/XML
  format and all remaining manifest fields.
- Leave out obsolete 32-bit dylibs/slices while retaining signed 64-bit code;
  read and package only `Payload/`.
- Read legacy Triple DES/RC2 PKCS#12 with MAC verification, plus existing
  unencrypted SideSign archives. Try the supplied, blank and selected team's
  certificate identifiers before rejecting a SideStore export. Portal matching
  remains mandatory before a key is adopted; failed imports do not revoke keys.
- Require a real device handshake response, not a reflected host request.
- Treat Apple's `au=repair` as logged in even with HTTP status 409.
- Fall back to jsDelivr for developer disk images and keep cached payloads.
- Retain only each failed source's own cached versions; ignore inaccurate source
  size metadata while checking actual HTTP length, ZIP structure and SHA-256.
- Normalize equivalent source addresses, pause retries for failed pictures and
  rate-limited hosts, release completed image timers and reset long lists when
  returning to Featured.
- Rebuild a failed listener promptly after suspension; redraw a resumed view
  and reopen a lost page only when it was open and has stopped requesting data.
  Closing the page or running a task suppresses automatic reopening.

Existing Chinese text, visual styling, animations, account/session reuse,
pairing preservation, main-profile recovery, certificate handoff and installation
entry points remain in place. The Python HTTP header fix is not applicable to
Rust's typed reqwest headers. a-Shell PiP, language selection, platform-switch
UI, enterprise-certificate workflow and its redesigned tab bar are different
platform/product features; they do not replace the existing Open Minis flow.

Production Rust regressions cover signing/packing, archive integrity, handshake
reflection and timeouts, DDI HTTP failure fallback, account stages, cache
isolation and page recovery policy. The browser suite exercises phone/tablet
actions, focus changes, empty passwords, resumed pages and cancellation.
