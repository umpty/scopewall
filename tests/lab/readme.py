import json, re, sys
# Takes the fenced blocks out of the README, in order: language, text.
text = open(sys.argv[1]).read()
blocks = [(m.group(1), m.group(2)) for m in re.finditer(r"```(\w*)\n(.*?)```", text, re.S)]
out = {"toml": None, "hosts": None, "install": None, "on4": None, "on6": None, "off": None, "run": None, "run_output": None, "check": None, "check_output": None}
for index, (lang, body) in enumerate(blocks):
    nxt = blocks[index + 1][1] if index + 1 < len(blocks) and blocks[index + 1][0] == "text" else None
    if lang == "toml" and out["toml"] is None: out["toml"] = body
    elif lang == "hosts": out["hosts"] = body
    elif lang == "sh" and "curl" in body: out["install"] = body
    elif lang == "sh" and "accept_ra" in body: out["on6"] = body
    elif lang == "sh" and "ip_forward=1" in body: out["on4"] = body
    elif lang == "sh" and "forwarding=0" in body: out["off"] = body
    elif lang == "sh" and "scopewall run" in body: out["run"], out["run_output"] = body, nxt
    elif lang == "sh" and "scopewall check" in body: out["check"], out["check_output"] = body, nxt
print(json.dumps(out))
