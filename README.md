# sml-sanitize

[![CI](https://github.com/sjqtentacles/sml-sanitize/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-sanitize/actions/workflows/ci.yml)

An allowlist HTML sanitizer in pure Standard ML, built on
[sml-html](https://github.com/sjqtentacles/sml-html). It takes untrusted HTML
and produces safe HTML according to a configurable policy: unknown tags are
unwrapped, dangerous tags and attributes are removed, and `javascript:` /
`data:` URLs are neutralized.

No dependencies beyond the vendored sml-html (+ sml-buffer), no FFI, no threads,
no clock, no randomness: the same input always produces the same output under
**MLton** and **Poly/ML**, with **stable attribute and child ordering** so the
serialized HTML is byte-identical across compilers.

Because sml-html is a builder/renderer and exposes **no parser**, sml-sanitize
ships its own small, tolerant HTML tokenizer/parser that produces `Html.node`
values (reusing sml-html's `node` datatype) and serializes them back through
`Html.render`, which always HTML-escapes text and attribute values.

## What it does

- **Unwraps** disallowed tags rather than deleting them — the tag is removed but
  its text and allowed children are kept (`<iframe>hi</iframe>` → `hi`). This is
  the typical sanitizer behaviour: content is preserved, structure is stripped.
- **Removes `<script>` and `<style>` entirely**, including their content,
  regardless of policy.
- **Strips disallowed attributes**, and always strips `on*` event handlers
  (`onclick`, `onerror`, …), case-insensitively, and `srcdoc`. Of a repeated
  attribute only the first is kept.
- **Neutralizes URLs**: URL-bearing attributes (`href`, `src`, `data`, `srcset`,
  …) whose scheme is not allowlisted (e.g. `javascript:`, `data:`) are dropped. Relative URLs
  (no scheme) are kept. The values of SVG animations (`to`, `values`, …) are
  checked in the same way. Numeric/entity-obfuscated schemes
  (`java&#115;cript:`, `javascript&#58;`) are decoded first, then rejected.
- **Escapes all text** on output (via sml-html), so injected markup in text or
  attribute values can never break out.
- **Decodes character references** (all the named ones of HTML, and numeric) to
  UTF-8, so `&eacute;` comes out as the character. Input should be UTF-8.

Tags and attribute names are lowercased; attributes are emitted in source order.

## API

```sml
structure Sanitize : sig
  type policy =
    { allowedTags     : string list
    , allowedAttrs    : (string * string list) list  (* tag -> attrs; "*" = global *)
    , allowUrlSchemes : string list }

  val defaultPolicy   : policy
  val parse           : string -> Html.node list      (* tolerant parser *)
  val sanitize        : policy -> string -> string
  val sanitizeWith    : policy -> string -> string    (* alias for sanitize *)
  val sanitizeDefault : string -> string              (* uses defaultPolicy *)
end
```

`defaultPolicy` allows basic formatting/structure tags (`p a b i em strong u s
ul ol li code pre blockquote br hr h1`–`h6 span div`), `href`/`title`/`name` on
`<a>`, `class`/`id`/`title` everywhere, and the `http` / `https` / `mailto`
schemes.

## Example

```sml
(* javascript: URL is neutralized, text preserved *)
val "<a>click me</a>" =
  Sanitize.sanitizeDefault "<a href=\"javascript:alert(1)\">click me</a>"

(* event handler stripped, child kept *)
val "<p>hi <b>bold</b></p>" =
  Sanitize.sanitizeDefault "<p onclick=\"evil()\">hi <b>bold</b></p>"

(* script removed with its content; unknown <iframe> unwrapped *)
val "<p>after</p>" = Sanitize.sanitizeDefault "<script>x()</script><p>after</p>"
val "text"         = Sanitize.sanitizeDefault "<iframe>text</iframe>"
```

Running [`examples/demo.sml`](examples/demo.sml) with `make example` prints:

```
sml-sanitize demo
=================

in : <p onclick="steal()">Hello <b>world</b> & <i>welcome</i></p>
out: <p>Hello <b>world</b> &amp; <i>welcome</i></p>

in : <a href="javascript:alert(document.cookie)">click me</a>
out: <a>click me</a>

in : <a href="https://example.com" title="safe">a real link</a>
out: <a href="https://example.com" title="safe">a real link</a>

in : <script>alert(1)</script><p>after the script</p>
out: <p>after the script</p>

in : <img src=x onerror=alert(1)><blockquote>quoted</blockquote>
out: <blockquote>quoted</blockquote>

in : <iframe src="http://evil">fallback text</iframe>
out: fallback text

in : <p>5 < 6 && 7 > 3, said "Bob"</p>
out: <p>5 &lt; 6 &amp;&amp; 7 &gt; 3, said &quot;Bob&quot;</p>

with a strict { p only } policy:
in : <p class="x"><a href="http://x">link</a> kept text</p>
out: <p>link kept text</p>
```

## Build & test

Requires [MLton](http://mlton.org/) and/or [Poly/ML](https://polyml.org/).

```sh
make test        # build + run the suite under MLton
make test-poly   # run the suite under Poly/ML
make all-tests   # both
make example     # build + run the demo
make clean
```

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-sanitize
smlpkg sync
```

Reference `src/sanitize.mlb` from your own `.mlb` (MLton / MLKit); it pulls in
the vendored sml-html. For Poly/ML, `use` the sources in dependency order (see
the `test-poly` target in the [Makefile](Makefile)).

## Layout

```
sml.pkg                                       smlpkg manifest (requires sml-html)
Makefile                                      MLton + Poly/ML targets
.github/workflows/ci.yml                      CI: MLton + Poly/ML
src/
  entities.sml    named character references
  sanitize.sig    SANITIZE signature
  sanitize.sml    tolerant parser + allowlist filter
  sanitize.mlb    library basis (brings vendored sml-html)
lib/github.com/sjqtentacles/                  VENDORED dependencies
  sml-html/       HTML AST + safe renderer
  sml-buffer/     string buffer (sml-html's own dep)
examples/
  demo.sml        XSS payloads cleaned through the default policy
test/
  harness.sml     shared assertion harness
  test.sml        canonical XSS vectors (86 checks)
  entry.sml / main.sml
```

## Tests

86 deterministic checks against real XSS payloads: `javascript:` / `data:` URL
neutralization (including numeric- and colon-entity obfuscation), `on*` event
handler stripping, `<script>`/`<style>` removal with content, tag unwrapping
that preserves children, entity decode/re-escape round-trips, and tolerant
parsing (unclosed tags, stray closes, comments, doctypes). Run `make all-tests`
to verify identical output under both compilers.

## License

MIT. See [LICENSE](LICENSE).
