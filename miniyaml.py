"""Tiny YAML-subset parser (maps, sequences, scalars, flow lists, block scalars). Enough for Sigma rules.
No anchors/aliases, no flow maps, no multi-document files."""
import re


class YamlError(ValueError):
    pass


_KV = re.compile(r"^([^:'\"\s#-][^:]*?|-[^:\s][^:]*?)\s*:(?:\s+(.*)|)$")


def _strip_comment(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in ("'", '"') and (i == 0 or line[i - 1] in " \t:[,-"):
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(v):
    v = v.strip()
    if v == "":
        return None
    if v[0] == "'" and v[-1] == "'" and len(v) >= 2:
        return v[1:-1].replace("''", "'")
    if v[0] == '"' and v[-1] == '"' and len(v) >= 2:
        return v[1:-1].replace('\\"', '"')
    if v[0] == "[" and v[-1] == "]":
        return _flow_list(v[1:-1])
    low = v.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def _flow_list(inner):
    items, cur, q = [], [], None
    for ch in inner:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in ("'", '"'):
            q = ch
            cur.append(ch)
        elif ch == ",":
            items.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        items.append("".join(cur))
    return [_scalar(i) for i in items]


def parse_yaml(text):
    lines = []
    for raw in text.replace("\t", "    ").splitlines():
        s = _strip_comment(raw)
        if s.strip() and s.strip() != "---":
            lines.append((len(s) - len(s.lstrip(" ")), s.strip()))
    if not lines:
        return {}
    pos = [0]

    def block(indent):
        if lines[pos[0]][1] == "-" or lines[pos[0]][1].startswith("- "):
            return seq(indent)
        return mapping(indent)

    def mapping(indent):
        d = {}
        while pos[0] < len(lines) and lines[pos[0]][0] == indent and not (
                lines[pos[0]][1] == "-" or lines[pos[0]][1].startswith("- ")):
            txt = lines[pos[0]][1]
            m = _KV.match(txt)
            if not m:
                raise YamlError("Cannot parse line: %r" % txt)
            key, val = m.group(1).strip(), (m.group(2) or "").strip()
            pos[0] += 1
            if val in ("|", ">", "|-", ">-"):
                parts = []
                while pos[0] < len(lines) and lines[pos[0]][0] > indent:
                    parts.append(lines[pos[0]][1])
                    pos[0] += 1
                d[key] = ("\n" if val.startswith("|") else " ").join(parts)
            elif val == "":
                if pos[0] < len(lines) and (lines[pos[0]][0] > indent or (
                        lines[pos[0]][0] == indent and (lines[pos[0]][1] == "-" or lines[pos[0]][1].startswith("- ")))):
                    d[key] = block(lines[pos[0]][0])
                else:
                    d[key] = None
            else:
                d[key] = _scalar(val)
        return d

    def seq(indent):
        out = []
        while pos[0] < len(lines) and lines[pos[0]][0] == indent and (
                lines[pos[0]][1] == "-" or lines[pos[0]][1].startswith("- ")):
            txt = lines[pos[0]][1][1:]
            lead = len(txt) - len(txt.lstrip(" "))
            rest = txt.strip()
            if rest == "":
                pos[0] += 1
                if pos[0] < len(lines) and lines[pos[0]][0] > indent:
                    out.append(block(lines[pos[0]][0]))
                else:
                    out.append(None)
            elif _KV.match(rest) and rest[0] not in "'\"[":
                lines[pos[0]] = (indent + 1 + lead, rest)
                out.append(mapping(indent + 1 + lead))
            else:
                pos[0] += 1
                out.append(_scalar(rest))
        return out

    result = block(lines[0][0])
    if pos[0] < len(lines):
        raise YamlError("Unexpected content near: %r" % lines[pos[0]][1])
    return result
