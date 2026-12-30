(* sanitize.sig

   An allowlist HTML sanitizer built on the sml-html AST. Untrusted HTML is
   parsed by a small, tolerant internal parser into `Html.node` values, then
   filtered against a policy and re-serialized with `Html.render` (which always
   HTML-escapes text and attribute values).

   Sanitizing rules (see README for the full rationale):
     - tags not in `allowedTags` are UNWRAPPED: the tag is dropped but its text
       and allowed children are kept (typical sanitizer behaviour);
     - `<script>` and `<style>` are removed ENTIRELY, including their content,
       regardless of policy;
     - attributes not allowed for a tag are dropped; `on*` event-handler
       attributes are always dropped;
     - URL attributes (href, src, data, srcset, ...) with a scheme that is not
       in `allowUrlSchemes` (e.g. `javascript:`, `data:`) have the attribute
       dropped; relative URLs (no scheme) are kept;
     - so have `to`, `from`, `by` and `values` of SVG animation elements, which
       can set such an attribute;
     - `srcdoc` is always dropped, since its value is an HTML document;
     - of a repeated attribute only the first is kept;
     - character references are decoded to UTF-8, so the output is UTF-8 if the
       input is;
     - output attribute and child ordering is stable (source order), so the
       serialized HTML is deterministic and byte-identical across compilers. *)

signature SANITIZE =
sig
  (* A sanitization policy.
       allowedTags     : tag names (lowercase) that survive sanitization.
       allowedAttrs    : per-tag allowed attribute names; the key "*" lists
                         attributes allowed on every tag.
       allowUrlSchemes : URL schemes (lowercase, e.g. "http") permitted in
                         URL-bearing attributes. *)
  type policy =
    { allowedTags     : string list
    , allowedAttrs    : (string * string list) list
    , allowUrlSchemes : string list }

  (* A sensible default: basic formatting/structure tags, href/title/etc., and
     the http/https/mailto schemes only. *)
  val defaultPolicy : policy

  (* Tolerantly parse untrusted HTML into an `Html.node` tree (entities are
     decoded so a later `Html.render` round-trips correctly). Exposed for
     advanced callers; `sanitize` is the usual entry point. *)
  val parse : string -> Html.node list

  (* Sanitize an untrusted HTML string against a policy. *)
  val sanitize     : policy -> string -> string

  (* Explicit alias for `sanitize`, reading nicely at call sites. *)
  val sanitizeWith : policy -> string -> string

  (* Sanitize against `defaultPolicy`. *)
  val sanitizeDefault : string -> string
end
