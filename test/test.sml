(* test.sml -- canonical sanitizer vectors (real XSS payloads).

   Every expected string is computed by hand from the documented policy so the
   suite pins exact, byte-identical output under MLton and Poly/ML. *)

structure Tests =
struct
  open Harness

  val d = Sanitize.sanitizeDefault

  (* A policy that keeps <img> (with src/alt) so attribute-level stripping can
     be observed rather than the whole element vanishing. *)
  val imgPolicy : Sanitize.policy =
    { allowedTags     = ["img","p","a"]
    , allowedAttrs    = [("img", ["src","alt"]), ("a", ["href"])]
    , allowUrlSchemes = ["http","https"] }

  fun suiteUrls () =
    ( section "url / scheme neutralisation"
    ; checkString "javascript: href dropped"
        ("<a>x</a>", d "<a href=\"javascript:alert(1)\">x</a>")
    ; checkString "javascript via numeric entity dropped"
        ("<a>x</a>", d "<a href=\"java&#115;cript:alert(1)\">x</a>")
    ; checkString "javascript via colon entity dropped"
        ("<a>x</a>", d "<a href=\"javascript&#58;alert(1)\">x</a>")
    ; checkString "data: href dropped"
        ("<a>x</a>", d "<a href=\"data:text/html,evil\">x</a>")
    ; checkString "mailto kept"
        ("<a href=\"mailto:a@b.com\">mail</a>", d "<a href=\"mailto:a@b.com\">mail</a>")
    ; checkString "https + title kept, source order"
        ("<a href=\"https://x.com\" title=\"t\">link</a>",
         d "<a href=\"https://x.com\" title=\"t\">link</a>")
    ; checkString "relative url kept"
        ("<a href=\"/page\">p</a>", d "<a href=\"/page\">p</a>")
    ; checkString "fragment url kept"
        ("<a href=\"#top\">p</a>", d "<a href=\"#top\">p</a>") )

  fun suiteAttrs () =
    ( section "attribute stripping"
    ; checkString "onclick stripped, child kept"
        ("<p>hi <b>bold</b></p>", d "<p onclick=\"evil()\">hi <b>bold</b></p>")
    ; checkString "on* case-insensitive, multiple"
        ("<a href=\"http://x\">k</a>",
         d "<a href=\"http://x\" onmouseover=\"e\" ONCLICK=\"e\">k</a>")
    ; checkString "uppercase tag + attr normalised"
        ("<a href=\"http://x\">k</a>", d "<A HREF=\"http://x\">k</A>")
    ; checkString "disallowed attr dropped (href on p)"
        ("<p>hi</p>", d "<p href=\"http://x\">hi</p>")
    ; checkString "img onerror stripped, src kept (custom policy)"
        ("<img src=\"x\">", Sanitize.sanitize imgPolicy "<img src=x onerror=alert(1)>")
    ; checkString "img js src dropped, alt kept (custom policy)"
        ("<img alt=\"a\">",
         Sanitize.sanitize imgPolicy "<img src=\"javascript:alert(1)\" alt=\"a\">") )

  fun suiteTags () =
    ( section "tag drop / unwrap / remove"
    ; checkString "script removed entirely"
        ("", d "<script>alert(1)</script>")
    ; checkString "script removed with surrounding text"
        ("<p>hithere</p>", d "<p>hi<script>alert(1)</script>there</p>")
    ; checkString "style removed with content"
        ("<p>hi</p>", d "<p><style>x{color:red}</style>hi</p>")
    ; checkString "iframe unwrapped, text kept"
        ("text", d "<iframe src=\"evil\">text</iframe>")
    ; checkString "disallowed wrapper unwraps, keeps allowed child"
        ("<div><p>keep</p></div>", d "<div><iframe><p>keep</p></iframe></div>")
    ; checkString "svg onload payload removed"
        ("", d "<svg onload=alert(1)>")
    ; checkString "img payload (not allowed) vanishes by default"
        ("", d "<img src=x onerror=\"alert(document.cookie)\">")
    ; checkString "nested allowed tags preserved"
        ("<p>a <strong>b <em>c</em></strong> d</p>",
         d "<p>a <strong>b <em>c</em></strong> d</p>") )

  fun suiteText () =
    ( section "text / entity escaping"
    ; checkString "ampersand/lt/gt round-trip"
        ("<p>a &amp; b &lt; c &gt; d</p>", d "<p>a &amp; b &lt; c &gt; d</p>")
    ; checkString "quotes escaped on output"
        ("<p>say &quot;hi&quot; &amp; &#x27;bye&#x27;</p>",
         d "<p>say \"hi\" & 'bye'</p>")
    ; checkString "stray < treated as text"
        ("<p>1 &lt; 2</p>", d "<p>1 < 2</p>")
    ; checkString "comment removed"
        ("<p>ab</p>", d "<p>a<!-- secret -->b</p>")
    ; checkString "raw markup in disallowed attr cannot escape"
        ("<a>x</a>", d "<a href=\"data:text/html,<script>alert(1)</script>\">x</a>") )

  fun suiteTolerant () =
    ( section "tolerant parsing"
    ; checkString "unclosed tag auto-closed"
        ("<b>bold</b>", d "<b>bold")
    ; checkString "stray close tag ignored"
        ("<p>hi</p>", d "<p>hi</div></p>")
    ; checkString "doctype dropped"
        ("<p>hi</p>", d "<!DOCTYPE html><p>hi</p>")
    ; checkInt "parse yields one root node" (1, List.length (Sanitize.parse "<p>hi</p>")) )

  fun suiteApi () =
    ( section "api equivalences"
    ; checkString "sanitizeDefault = sanitize defaultPolicy"
        (Sanitize.sanitize Sanitize.defaultPolicy "<p onclick=x>hi</p>",
         Sanitize.sanitizeDefault "<p onclick=x>hi</p>")
    ; checkString "sanitizeWith = sanitize"
        (Sanitize.sanitize Sanitize.defaultPolicy "<a href=\"http://x\">k</a>",
         Sanitize.sanitizeWith Sanitize.defaultPolicy "<a href=\"http://x\">k</a>") )

  fun run () =
    ( reset ()
    ; suiteUrls ()
    ; suiteAttrs ()
    ; suiteTags ()
    ; suiteText ()
    ; suiteTolerant ()
    ; suiteApi ()
    ; Harness.run () )
end
