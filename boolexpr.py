"""Boolean condition parser shared by the Sigma engine and the YARA-lite scanner.

Grammar:  expr := and ('or' and)* ; and := not ('and' not)* ; not := 'not' not | primary
          primary := '(' expr ')' | quantifier | atom
          quantifier := (N | any | all | '1') 'of' (them | name-glob | '(' name-glob {, name-glob} ')')
The compiled expression is a function f(env) -> bool where env has .lookup(name) and .names().
"""
import fnmatch
import re


class BoolError(ValueError):
    pass


def tokenize(s):
    return re.findall(r"\(|\)|,|[^\s(),]+", s)


class Parser:
    def __init__(self, text, atom_hook=None):
        self.toks = tokenize(text)
        self.i = 0
        self.atom_hook = atom_hook

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self):
        t = self.peek()
        if t is None:
            raise BoolError("Unexpected end of condition")
        self.i += 1
        return t

    def parse(self):
        if not self.toks:
            raise BoolError("Empty condition")
        f = self.expr()
        if self.peek() is not None:
            raise BoolError("Unexpected token: %s" % self.peek())
        return f

    def expr(self):
        parts = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.next()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else (lambda env: any(p(env) for p in parts))

    def and_expr(self):
        parts = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.next()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else (lambda env: all(p(env) for p in parts))

    def not_expr(self):
        if (self.peek() or "").lower() == "not":
            self.next()
            inner = self.not_expr()
            return lambda env: not inner(env)
        return self.primary()

    def primary(self):
        t = self.peek()
        if t is None:
            raise BoolError("Unexpected end of condition")
        if t == "(":
            self.next()
            f = self.expr()
            if self.next() != ")":
                raise BoolError("Missing )")
            return f
        low = t.lower()
        if (low in ("any", "all") or re.fullmatch(r"\d+", low)) and self.i + 1 < len(self.toks) and self.toks[self.i + 1].lower() == "of":
            return self.quantifier()
        self.next()
        if self.atom_hook:
            r = self.atom_hook(t, self)
            if r is not None:
                return r
        return lambda env, n=t: bool(env.lookup(n))

    def quantifier(self):
        q = self.next().lower()
        self.next()  # 'of'
        pats = []
        t = self.next()
        if t == "(":
            while True:
                pats.append(self.next())
                nt = self.next()
                if nt == ")":
                    break
                if nt != ",":
                    raise BoolError("Expected , or ) in name list")
        else:
            pats.append(t)

        def f(env):
            names = env.names()
            sel = []
            for p in pats:
                if p.lower() == "them":
                    sel.extend(names)
                else:
                    sel.extend(n for n in names if fnmatch.fnmatchcase(n, p))
            sel = list(dict.fromkeys(sel))
            if not sel:
                return False
            hits = sum(1 for n in sel if env.lookup(n))
            if q == "all":
                return hits == len(sel)
            need = 1 if q == "any" else int(q)
            return hits >= need
        return f


def compile_condition(text, atom_hook=None):
    return Parser(text, atom_hook).parse()
