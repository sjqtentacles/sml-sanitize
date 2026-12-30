(* sanitize.sml -- allowlist HTML sanitizer over the sml-html AST.

   Pipeline:  untrusted string
                -> tokenize  (tolerant, never raises)
                -> build     (stack-based tree with auto-closing)
                -> filter    (policy: drop/unwrap tags, strip attrs/urls)
                -> Html.render  (escapes text + attribute values)

   Everything is pure and deterministic; child/attribute order follows source
   order, so output is byte-identical across MLton and Poly/ML. *)

structure Sanitize :> SANITIZE =
struct
  open Html

  type policy =
    { allowedTags     : string list
    , allowedAttrs    : (string * string list) list
    , allowUrlSchemes : string list }

  fun lower s = String.map Char.toLower s

  fun member (x, xs) = List.exists (fn y => y = x) xs

  (* ---- HTML5 void elements (never have children) ---------------------- *)
  fun isVoid tag =
    case tag of
        "area" => true | "base" => true | "br" => true | "col" => true
      | "embed" => true | "hr" => true | "img" => true | "input" => true
      | "link" => true | "meta" => true | "param" => true | "source" => true
      | "track" => true | "wbr" => true | _ => false

  (* Elements whose content is raw text and must be removed wholesale. *)
  fun isRawDrop tag = (tag = "script") orelse (tag = "style")

  (* ---- entity decoding ------------------------------------------------ *)
  fun isWs c = c = #" " orelse c = #"\t" orelse c = #"\n" orelse c = #"\r" orelse c = #"\f"

  (* Numeric references 0x80-0x9F mean Windows-1252 characters. *)
  val windows1252 = Vector.fromList
    [ 0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021
    , 0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0x8D, 0x17D, 0x8F
    , 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014
    , 0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178 ]

  fun numericChar code =
    SanitizeEntities.utf8
      (if code = 0 orelse code > 0x10FFFF orelse (code >= 0xD800 andalso code <= 0xDFFF)
       then 0xFFFD
       else if code >= 0x80 andalso code <= 0x9F
       then Vector.sub (windows1252, code - 0x80)
       else code)

  (* Decode character references to UTF-8 as a browser does, so the canonical
     in-memory text holds real characters; Html.render re-escapes on output.
     Decoding matters for security too (e.g. javascript&#58;...). *)
  fun decodeEntities inAttr s =
    let
      val n = size s
      fun at i = String.sub (s, i)
      fun isAt (i, c) = i < n andalso at i = c

      fun digit (hex, c) =
        if Char.isDigit c then SOME (Char.ord c - Char.ord #"0")
        else if hex andalso Char.isHexDigit c
        then SOME (10 + (Char.ord (Char.toLower c) - Char.ord #"a"))
        else NONE

      (* i is just past "&#" *)
      fun numeric i =
        let
          val hex = isAt (i, #"x") orelse isAt (i, #"X")
          val start = if hex then i+1 else i
          (* stop counting above the last code point, so nothing overflows *)
          fun go (j, code) =
            case if j < n then digit (hex, at j) else NONE of
                NONE => (j, code)
              | SOME v => go (j+1, Int.min (0x110000, code * (if hex then 16 else 10) + v))
          val (j, code) = go (start, 0)
        in
          if j = start then NONE
          else SOME (numericChar code, if isAt (j, #";") then j+1 else j)
        end

      (* i is just past "&" *)
      fun named i =
        let
          fun nameEnd j = if j < n andalso Char.isAlphaNum (at j) then nameEnd (j+1) else j
          val j = nameEnd i
          (* the longest name that works without ';' *)
          fun legacy k =
            if k = 0 then NONE
            else
              let val name = String.substring (s, i, k) in
                if not (SanitizeEntities.isLegacy name) then legacy (k-1)
                (* in an attribute, "?a=1&copy=2" is not a reference *)
                else if inAttr andalso i+k < n
                        andalso (at (i+k) = #"=" orelse Char.isAlphaNum (at (i+k)))
                then NONE
                else Option.map (fn t => (t, i+k)) (SanitizeEntities.find name)
              end
          val full = if isAt (j, #";")
                     then SanitizeEntities.find (String.substring (s, i, j-i)) else NONE
        in
          case full of
              SOME t => SOME (t, j+1)
            | NONE => legacy (Int.min (j-i, SanitizeEntities.maxLegacy))
        end

      (* s[start..i) is text not yet copied *)
      fun loop (i, start, acc) =
        if i >= n then String.concat (List.rev (String.extract (s, start, NONE) :: acc))
        else if at i <> #"&" then loop (i+1, start, acc)
        else
          case if isAt (i+1, #"#") then numeric (i+2) else named (i+1) of
              SOME (t, j) => loop (j, j, t :: String.substring (s, start, i-start) :: acc)
            | NONE => loop (i+1, start, acc)
    in
      loop (0, 0, [])
    end

  (* ---- repeated attributes -------------------------------------------- *)
  fun sort less xs =
    let
      fun merge ([], ys) = ys
        | merge (xs, []) = xs
        | merge (x :: xs, y :: ys) =
            if less (y, x) then y :: merge (x :: xs, ys) else x :: merge (xs, y :: ys)
    in
      case xs of
          [] => xs
        | [_] => xs
        | _ => let val k = List.length xs div 2
               in merge (sort less (List.take (xs, k)), sort less (List.drop (xs, k))) end
    end

  (* Keep the first attribute of each name, as an HTML parser does. The list is
     sorted rather than searched, so a tag with very many attributes is no
     problem. *)
  fun dropRepeats attrs =
    let
      val indexed =
        ListPair.zip (List.tabulate (List.length attrs, fn i => i),
                      List.map (fn (a as (name, _)) => (lower name, a)) attrs)
      fun byName ((i, (a, _)), (j, (b, _))) =
        case String.compare (a, b) of LESS => true | EQUAL => i < j | GREATER => false
      fun firsts (x :: y :: rest) =
            if #1 (#2 x) = #1 (#2 y) then firsts (x :: rest) else x :: firsts (y :: rest)
        | firsts xs = xs
    in
      List.map (fn (_, (_, a)) => a)
        (sort (fn ((i, _), (j, _)) => i < j) (firsts (sort byName indexed)))
    end

  (* ---- tokenizer ------------------------------------------------------ *)
  datatype tok =
      TText  of string
    | TOpen  of string * (string * string) list * bool   (* tag, attrs, selfClose *)
    | TClose of string

  fun isNameStart c = Char.isAlpha c
  fun isNameChar  c = Char.isAlphaNum c orelse c = #"-" orelse c = #":" orelse c = #"_"

  fun tokenize s =
    let
      val n = size s
      fun at i = String.sub (s, i)

      fun skipWs i = if i < n andalso isWs (at i) then skipWs (i+1) else i

      (* read a tag/attr name; returns (name, nextIndex) *)
      fun readName i =
        let
          fun go j = if j < n andalso isNameChar (at j) then go (j+1) else j
          val j = go i
        in (String.substring (s, i, j-i), j) end

      (* read an attribute value; returns (value, nextIndex) *)
      fun readValue i =
        if i >= n then ("", i)
        else if at i = #"\"" then
          let fun go j = if j < n andalso at j <> #"\"" then go (j+1) else j
              val j = go (i+1)
          in (String.substring (s, i+1, j-(i+1)), if j < n then j+1 else j) end
        else if at i = #"'" then
          let fun go j = if j < n andalso at j <> #"'" then go (j+1) else j
              val j = go (i+1)
          in (String.substring (s, i+1, j-(i+1)), if j < n then j+1 else j) end
        else
          let fun go j = if j < n andalso not (isWs (at j)) andalso at j <> #">" then go (j+1) else j
              val j = go i
          in (String.substring (s, i, j-i), j) end

      fun attrsOf acc = dropRepeats (List.rev acc)

      (* parse attributes until '>' or '/>'; returns (attrs, selfClose, nextIndex)
         nextIndex points just past '>' *)
      fun readAttrs (i, acc) =
        let val i = skipWs i in
          if i >= n then (attrsOf acc, false, i)
          else if at i = #">" then (attrsOf acc, false, i+1)
          else if at i = #"/" then
            (if i+1 < n andalso at (i+1) = #">" then (attrsOf acc, true, i+2)
             else readAttrs (i+1, acc))  (* stray slash *)
          else
            let
              val (name, i2) = readName i
            in
              if name = "" then readAttrs (i+1, acc)  (* skip a stray char *)
              else
                let val j = skipWs i2 in
                  if j < n andalso at j = #"=" then
                    let
                      val k = skipWs (j+1)
                      val (value, i3) = readValue k
                    in readAttrs (i3, (name, decodeEntities true value) :: acc) end
                  else
                    readAttrs (i2, (name, "") :: acc)  (* boolean attribute *)
                end
            end
        end

      (* skip raw-text element content (script/style) up to matching close. The
         name must end there: </scripts> does not close a script. *)
      fun skipRaw (tag, i) =
        let
          val close = "</" ^ tag
          val cl = size close
          fun matchAt j =
            j + cl < n
            andalso lower (String.substring (s, j, cl)) = close
            andalso (isWs (at (j+cl)) orelse at (j+cl) = #"/" orelse at (j+cl) = #">")
          fun go j =
            if j >= n then n
            else if at j = #"<" andalso matchAt j then
              (* advance past the close tag's '>' *)
              let fun toGt k = if k < n andalso at k <> #">" then toGt (k+1)
                               else if k < n then k+1 else k
              in toGt (j+cl) end
            else go (j+1)
        in go i end

      (* HTML ignores one newline at the start of these; Html.render writes it
         back when the text itself starts with one. *)
      fun skipNewline (name, k) =
        if not (member (name, ["pre","textarea","listing"])) orelse k >= n then k
        else if at k = #"\n" then k+1
        else if at k = #"\r" then if k+1 < n andalso at (k+1) = #"\n" then k+2 else k+1
        else k

      fun loop (i, acc) =
        if i >= n then List.rev acc
        else if at i = #"<" then
          if i+1 < n andalso at (i+1) = #"!" then
            (* comment or declaration *)
            if i+3 < n andalso at (i+2) = #"-" andalso at (i+3) = #"-" then
              let
                fun has (j, t) =
                  j + size t <= n andalso String.substring (s, j, size t) = t
                (* "-->" or "--!>" *)
                fun toEnd j =
                  if j >= n then n
                  else if at j <> #"-" then toEnd (j+1)
                  else if has (j, "-->") then j+3
                  else if has (j, "--!>") then j+4
                  else toEnd (j+1)
                (* "<!-->" and "<!--->" are whole comments *)
                val j = i+4
                val stop = if has (j, ">") then j+1
                           else if has (j, "->") then j+2
                           else toEnd j
              in loop (stop, acc) end
            else
              let fun toGt j = if j < n andalso at j <> #">" then toGt (j+1)
                               else if j < n then j+1 else j
              in loop (toGt (i+2), acc) end
          else if i+1 < n andalso at (i+1) = #"?" then
            (* "<?xml ...>" is a comment in HTML *)
            let fun toGt j = if j >= n then n else if at j = #">" then j+1 else toGt (j+1)
            in loop (toGt (i+2), acc) end
          else if i+1 < n andalso at (i+1) = #"/" then
            (* close tag *)
            let
              val (name, j) = readName (i+2)
              fun toGt k = if k < n andalso at k <> #">" then toGt (k+1)
                           else if k < n then k+1 else k
            in
              if name = "" then loop (i+1, TText "<" :: acc)
              else loop (toGt j, TClose (lower name) :: acc)
            end
          else if i+1 < n andalso isNameStart (at (i+1)) then
            (* open tag *)
            let
              val (rawName, j) = readName (i+1)
              val name = lower rawName
              val (attrs, selfClose, k) = readAttrs (j, [])
            in
              if isRawDrop name then
                (* drop the element AND its content entirely; HTML ignores the
                   slash of <script/> *)
                loop (skipRaw (name, k), acc)
              else
                loop (if selfClose then k else skipNewline (name, k),
                      TOpen (name, attrs, selfClose) :: acc)
            end
          else
            (* a stray '<' that is not a tag: literal text *)
            loop (i+1, TText "<" :: acc)
        else
          (* text run up to next '<' *)
          let
            fun go j = if j < n andalso at j <> #"<" then go (j+1) else j
            val j = go i
            val raw = String.substring (s, i, j-i)
          in loop (j, TText (decodeEntities false raw) :: acc) end
    in
      loop (0, [])
    end

  (* ---- tree building (stack with auto-closing) ------------------------ *)
  type frame = { tag : string, attrs : (string * string) list, kids : node list }

  fun foldInto (f : frame, p : frame) : frame =
    let val nd = Element { tag = #tag f, attrs = #attrs f, children = List.rev (#kids f) }
    in { tag = #tag p, attrs = #attrs p, kids = nd :: #kids p } end

  fun addKid (nd, stack) =
    case stack of
        (top : frame) :: rest =>
          ({ tag = #tag top, attrs = #attrs top, kids = nd :: #kids top } : frame) :: rest
      | [] => []

  fun closeTag (tagL, stack) =
    let
      fun go st =
        case st of
            f :: rest =>
              (case rest of
                   [] => NONE     (* f is the sentinel: no matching open *)
                 | p :: ps =>
                     let val merged = foldInto (f, p) :: ps
                     in if #tag f = tagL then SOME merged else go merged end)
          | [] => NONE
    in
      case go stack of SOME st => st | NONE => stack  (* stray close: ignore *)
    end

  fun build toks =
    let
      val root : frame = { tag = "", attrs = [], kids = [] }
      fun step (tok, stack) =
        case tok of
            TText txt =>
              if txt = "" then stack else addKid (Text txt, stack)
          | TOpen (tag, attrs, selfClose) =>
              if selfClose orelse isVoid tag then
                addKid (Element { tag = tag, attrs = attrs, children = [] }, stack)
              else
                ({ tag = tag, attrs = attrs, kids = [] } : frame) :: stack
          | TClose tag => closeTag (tag, stack)
      val stack = List.foldl step [root] toks
      fun finish st =
        case st of
            [r] => List.rev (#kids r)
          | f :: p :: ps => finish (foldInto (f, p) :: ps)
          | [] => []
    in finish stack end

  fun parse s = build (tokenize s)

  (* ---- URL scheme checking ------------------------------------------- *)
  fun isUrlAttr name =
    member (name, ["href","src","action","formaction","poster","cite",
                   "background","longdesc","xlink:href",
                   "data","ping","manifest","codebase","archive","classid",
                   "usemap","profile","icon","lowsrc","dynsrc",
                   "srcset","imagesrcset"])

  (* <animate attributeName="href" to="javascript:..."> sets the link, so the
     values of an animation are checked as URLs too. *)
  fun isAnimated (tag, name) =
    (tag = "set" orelse String.isPrefix "animate" tag)
    andalso member (name, ["to","from","by","values"])

  (* The URLs of a srcset, split as WHATWG HTML 4.8.4.2.1 does. A comma ends a
     candidate only after its URL or descriptors, so URLs may contain commas. *)
  fun srcsetUrls s =
    let
      val n = size s
      fun at i = String.sub (s, i)
      fun skip p i = if i < n andalso p (at i) then skip p (i+1) else i
      fun descriptors i =
        if i >= n then i
        else if at i = #"," then i+1
        else if at i = #"(" then descriptors (skip (fn c => c <> #")") i)
        else descriptors (i+1)
      fun go (i, acc) =
        let val i = skip (fn c => isWs c orelse c = #",") i in
          if i >= n then acc
          else
            let
              val j = skip (not o isWs) i
              fun trim k = if at (k-1) = #"," then trim (k-1) else k
              val k = trim j
            in
              go (if k < j then j else descriptors j, String.substring (s, i, k-i) :: acc)
            end
        end
    in go (0, []) end

  (* The URLs in the value of a URL attribute. *)
  fun urlsOf (name, value) =
    case name of
        "srcset" => srcsetUrls value
      | "imagesrcset" => srcsetUrls value
      | "ping" => String.tokens isWs value
      | "archive" => String.tokens (fn c => isWs c orelse c = #",") value
      | "values" => String.tokens (fn c => c = #";") value
      | _ => [value]

  (* The scheme of a URL, lowercased, if it has one before any /, ?, #. Control
     and whitespace characters are stripped first (obfuscation defence). *)
  fun urlScheme url =
    let
      val cleaned =
        String.translate (fn c => if Char.ord c <= 32 then "" else String.str c) url
      val m = size cleaned
      fun scan i =
        if i >= m then NONE
        else
          let val c = String.sub (cleaned, i) in
            if c = #":" then SOME (lower (String.substring (cleaned, 0, i)))
            else if c = #"/" orelse c = #"?" orelse c = #"#" then NONE
            else scan (i+1)
          end
    in scan 0 end

  fun urlPermitted (schemes, url) =
    case urlScheme url of
        NONE => true                      (* relative URL: safe *)
      | SOME sc => member (sc, schemes)

  (* ---- policy filtering ----------------------------------------------- *)
  fun allowedAttrNames (policy : policy, tag) =
    let
      val per = case List.find (fn (t,_) => t = tag) (#allowedAttrs policy) of
                    SOME (_, names) => names | NONE => []
      val glob = case List.find (fn (t,_) => t = "*") (#allowedAttrs policy) of
                     SOME (_, names) => names | NONE => []
    in per @ glob end

  fun keepAttr (policy, tag) (name, value) =
    let val nm = lower name in
      if String.isPrefix "on" nm then NONE           (* event handler *)
      else if nm = "srcdoc" then NONE                (* a whole HTML document *)
      else if not (member (nm, allowedAttrNames (policy, tag))) then NONE
      else if (isUrlAttr nm orelse isAnimated (tag, nm))
              andalso List.exists (fn u => not (urlPermitted (#allowUrlSchemes policy, u)))
                                  (urlsOf (nm, value))
      then NONE
      else SOME (nm, value)
    end

  fun filterAttrs (policy, tag, attrs) =
    List.mapPartial (keepAttr (policy, tag)) attrs

  (* Html.render writes text in these as it is, since a browser does not decode
     it there. Escape it all the same: the output then stays text wherever it is
     pasted, and sanitising it again changes nothing. *)
  fun escapeText tag nodes =
    if member (tag, ["iframe","noembed","noframes","xmp"])
    then List.map (fn Text s => Raw (Html.render (Text s)) | nd => nd) nodes
    else nodes

  (* Sanitize a node into a node list (disallowed tags expand to their kids). *)
  fun scrub policy node =
    case node of
        Text s => [Text s]
      | Raw s => [Text s]                              (* never trust raw input *)
      | Element { tag, attrs, children } =>
          let
            val tagL = lower tag
            val kids = List.concat (List.map (scrub policy) children)
          in
            if isRawDrop tagL then []                  (* script/style: gone *)
            else if member (tagL, #allowedTags policy) then
              [ Element { tag = tagL
                        , attrs = filterAttrs (policy, tagL, attrs)
                        , children = escapeText tagL kids } ]
            else kids                                  (* unwrap: keep content *)
          end

  fun sanitize policy s =
    Html.renderList (List.concat (List.map (scrub policy) (parse s)))

  val sanitizeWith = sanitize

  val defaultPolicy =
    { allowedTags =
        [ "p","a","b","i","em","strong","u","s","ul","ol","li","code","pre"
        , "blockquote","br","hr","h1","h2","h3","h4","h5","h6","span","div" ]
    , allowedAttrs =
        [ ("a",   ["href","title","name"])
        , ("*",   ["class","id","title"]) ]
    , allowUrlSchemes = ["http","https","mailto"] }

  fun sanitizeDefault s = sanitize defaultPolicy s
end
