"""Sigma style detection rules: field modifiers, value matching, condition
parsing and evaluation and the rule compilation pipeline.

A rule walks ``received -> parsed -> validated -> compiled -> matched``; every
rejected step leaves the session where it was.
"""

from __future__ import annotations

import copy
import re

MODIFIERS = ("all", "contains", "endswith", "re", "startswith")
MODES = ("contains", "endswith", "re", "startswith")
STAGES = ("received", "parsed", "validated", "compiled", "matched")

# A field name is lower case and made only of letters, digits, underscores and
# dots.  Selection names stay lower case identifiers as well.
_FIELD = re.compile(r"[a-z0-9_.]+\Z")
_SELECTION = re.compile(r"[a-z][a-z0-9_]*\Z")
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_]*|\d+)")


def parse_field(text):
    """Parse a ``Name|modifier`` selection key."""
    if not isinstance(text, str) or not text:
        raise ValueError("field must be a non-empty string")
    parts = text.split("|")
    name = parts[0].strip().lower()
    if not _FIELD.match(name):
        raise ValueError("bad field name: %r" % (parts[0],))
    modifiers = []
    seen = set()
    for raw in parts[1:]:
        modifier = raw.strip()
        if modifier not in MODIFIERS:
            raise ValueError("unknown modifier: %r" % (modifier,))
        if modifier in seen:
            raise ValueError("duplicate modifier: %r" % (modifier,))
        seen.add(modifier)
        modifiers.append(modifier)
    modes = [item for item in modifiers if item in MODES]
    if len(modes) > 1:
        raise ValueError("a field takes at most one match mode")
    return {"name": name, "modifiers": sorted(modifiers)}


def normalize_value(value, modifiers):
    """Resolve a value list and its match mode."""
    if not isinstance(modifiers, (list, tuple)):
        raise ValueError("modifiers must be a sequence")
    seen = set()
    for modifier in modifiers:
        if modifier not in MODIFIERS:
            raise ValueError("unknown modifier: %r" % (modifier,))
        if modifier in seen:
            raise ValueError("duplicate modifier: %r" % (modifier,))
        seen.add(modifier)
    modes = [item for item in modifiers if item in MODES]
    if len(modes) > 1:
        raise ValueError("a field takes at most one match mode")
    mode = modes[0] if modes else "eq"
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple)) and value:
        values = list(value)
    else:
        raise ValueError("value must be a string or a non-empty list")
    if mode == "re":
        for item in values:
            if not isinstance(item, str):
                raise ValueError("regex patterns must be strings")
            try:
                re.compile(item)
            except re.error as error:
                raise ValueError("invalid regular expression: %s" % error)
    else:
        for item in values:
            if not isinstance(item, str):
                raise ValueError("values must be strings")
    return {"values": values, "mode": mode, "all": "all" in modifiers}


def _pattern_hit(haystack, pattern, mode):
    if mode == "eq":
        return haystack == pattern.lower()
    if mode == "contains":
        return pattern.lower() in haystack
    if mode == "startswith":
        return haystack.startswith(pattern.lower())
    if mode == "endswith":
        return haystack.endswith(pattern.lower())
    if mode == "re":
        try:
            return re.compile(pattern, re.IGNORECASE).fullmatch(haystack) is not None
        except re.error as error:
            raise ValueError("invalid regular expression: %s" % error)
    raise ValueError("unknown match mode: %r" % (mode,))


def match_field(event, spec):
    """Return whether one event field satisfies a compiled matcher."""
    if not isinstance(event, dict) or not isinstance(spec, dict):
        raise ValueError("event and matcher must be mappings")
    name = spec.get("field")
    values = spec.get("values")
    if not isinstance(name, str) or not isinstance(values, (list, tuple)) or not values:
        raise ValueError("matcher needs a field and values")
    haystack = event.get(name)
    if haystack is None:
        return False
    if not isinstance(haystack, str):
        raise ValueError("event values must be strings")
    lowered = haystack.lower()
    hits = []
    for pattern in values:
        if not isinstance(pattern, str):
            raise ValueError("patterns must be strings")
        hits.append(_pattern_hit(lowered, pattern, spec.get("mode", "eq")))
    if spec.get("all"):
        return all(hits)
    return any(hits)


def _tokenize(text):
    tokens = []
    position = 0
    length = len(text)
    while position < length:
        match = _TOKEN.match(text, position)
        if not match:
            if not text[position:].strip():
                break
            raise ValueError("unexpected character in condition: %r" % (text[position:],))
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def parse_condition(text):
    """Parse a Sigma condition into an expression tree."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("condition must be a non-empty string")
    tokens = _tokenize(text)
    position = [0]

    def peek():
        return tokens[position[0]] if position[0] < len(tokens) else None

    def take():
        token = peek()
        position[0] += 1
        return token

    def primary():
        token = peek()
        if token == "(":
            take()
            node = disjunction()
            if take() != ")":
                raise ValueError("unbalanced parentheses")
            return node
        if token is None:
            raise ValueError("condition ends unexpectedly")
        if token == "not":
            take()
            return {"op": "not", "item": primary()}
        if token == "all":
            take()
            if take() != "of" or take() != "them":
                raise ValueError("malformed all of them")
            return {"op": "of", "count": None}
        if token.isdigit():
            count = int(take())
            if take() != "of" or take() != "them":
                raise ValueError("malformed N of them")
            if count < 1:
                raise ValueError("the count must be a positive integer")
            return {"op": "of", "count": count}
        name = take()
        if not _SELECTION.match(name):
            raise ValueError("bad selection name: %r" % (name,))
        return {"op": "ref", "name": name}

    def conjunction():
        items = [primary()]
        while peek() == "and":
            take()
            items.append(primary())
        if len(items) == 1:
            return items[0]
        return {"op": "and", "items": items}

    def disjunction():
        items = [conjunction()]
        while peek() == "or":
            take()
            items.append(conjunction())
        if len(items) == 1:
            return items[0]
        return {"op": "or", "items": items}

    tree = disjunction()
    if peek() is not None:
        raise ValueError("unexpected token: %r" % (peek(),))
    return tree


def evaluate_condition(tree, selections):
    """Evaluate a condition tree against selection outcomes."""
    if not isinstance(tree, dict):
        raise ValueError("condition tree must be a mapping")
    if not isinstance(selections, dict):
        raise ValueError("selections must be a mapping")
    op = tree.get("op")
    if op == "ref":
        name = tree.get("name")
        if name not in selections:
            raise ValueError("unknown selection: %r" % (name,))
        return bool(selections[name])
    if op == "not":
        return not evaluate_condition(tree.get("item"), selections)
    if op == "and":
        return all(evaluate_condition(item, selections) for item in tree.get("items", ()))
    if op == "or":
        return any(evaluate_condition(item, selections) for item in tree.get("items", ()))
    if op == "of":
        count = tree.get("count")
        if count is None:
            return all(bool(value) for value in selections.values())
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("the count must be a positive integer")
        hits = sum(1 for value in selections.values() if value)
        return hits >= count
    raise ValueError("unknown condition operation: %r" % (op,))


def _references(tree):
    if not isinstance(tree, dict):
        raise ValueError("condition tree must be a mapping")
    op = tree.get("op")
    if op == "ref":
        return {tree.get("name")}
    if op == "not":
        return _references(tree.get("item"))
    if op in ("and", "or"):
        found = set()
        for item in tree.get("items", ()):
            found |= _references(item)
        return found
    if op == "of":
        return set()
    raise ValueError("unknown condition operation: %r" % (op,))


def _compile_selection(name, specs):
    if not isinstance(name, str) or not _SELECTION.match(name):
        raise ValueError("bad selection name: %r" % (name,))
    if not isinstance(specs, (list, tuple)) or not specs:
        raise ValueError("selection %s needs entries" % name)
    compiled = []
    for spec in specs:
        if not isinstance(spec, dict):
            raise ValueError("selection entries must be mappings")
        field = parse_field(spec.get("field"))
        resolved = normalize_value(spec.get("value"), field["modifiers"])
        compiled.append(
            {
                "field": field["name"],
                "mode": resolved["mode"],
                "values": resolved["values"],
                "all": resolved["all"],
            }
        )
    return sorted(compiled, key=lambda item: item["field"])


def _check_rule(rule):
    """Validate the non-detection parts and return the detection mapping."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be a mapping")
    title = rule.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > 200:
        raise ValueError("rule needs a title of at most 200 characters")
    logsource = rule.get("logsource")
    if (
        not isinstance(logsource, dict)
        or not isinstance(logsource.get("product"), str)
        or not logsource["product"].strip()
    ):
        raise ValueError("rule needs a logsource product")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise ValueError("rule needs at least one detection entry")
    return detection


def _validate_rule(rule):
    detection = rule.get("detection") if isinstance(rule, dict) else None
    if not isinstance(detection, dict) or not detection:
        raise ValueError("rule needs at least one detection entry")
    tree = parse_condition(rule.get("condition"))
    for name in _references(tree):
        if name not in detection:
            raise ValueError("condition references an unknown selection: %r" % (name,))


def compile_rule(rule):
    """Compile a rule into its canonical form."""
    detection = _check_rule(rule)
    tree = parse_condition(rule.get("condition"))
    selections = {}
    for name, specs in detection.items():
        selections[name] = _compile_selection(name, specs)
    for name in _references(tree):
        if name not in selections:
            raise ValueError("condition references an unknown selection: %r" % (name,))
    return {
        "title": rule["title"],
        "logsource": {"product": rule["logsource"]["product"]},
        "selections": {name: selections[name] for name in sorted(selections)},
        "condition": tree,
    }


def _match_compiled(compiled, event):
    if not isinstance(event, dict):
        raise ValueError("event must be a mapping")
    outcomes = {}
    for name, specs in compiled["selections"].items():
        outcomes[name] = all(match_field(event, spec) for spec in specs)
    return evaluate_condition(compiled["condition"], outcomes)


def match_event(rule, event):
    """Return whether one event matches the rule."""
    return _match_compiled(compile_rule(rule), event)


def open_rule(rule):
    """Open a rule session at the received stage."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be a mapping")
    return {
        "stage": "received",
        "rule": copy.deepcopy(rule),
        "tree": None,
        "compiled": None,
        "match": None,
    }


def advance_rule(session, stage, payload=None):
    """Return a new rule session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live rule")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current_index = STAGES.index(session["stage"])
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("rule stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        if payload is not None:
            raise ValueError("parsing takes no payload")
        state["tree"] = parse_condition(state["rule"].get("condition"))
    elif stage == "validated":
        if payload is not None:
            raise ValueError("validation takes no payload")
        _validate_rule(state["rule"])
    elif stage == "compiled":
        if payload is not None:
            raise ValueError("compilation takes no payload")
        state["compiled"] = compile_rule(state["rule"])
    else:
        if not isinstance(payload, dict):
            raise ValueError("matching needs an event")
        compiled = state.get("compiled")
        if not isinstance(compiled, dict):
            compiled = compile_rule(state["rule"])
        state["match"] = _match_compiled(compiled, payload)
    state["stage"] = stage
    return state
