"""Writes WATCHED.md from what was measured."""

import re

MOST = 15


def shown(text):
    """The names come from the release, so nothing in them may become part of the page."""
    text = re.sub(r"[^\x20-\x7e]|[`|<>\[\]\\]", "?", text)
    return text if len(text) <= 200 else text[:200] + "..."


def some(names):
    listed = ", ".join(f"`{shown(name)}`" for name in names[:MOST])
    return listed + (f" and {len(names) - MOST} more" if len(names) > MOST else "")


def together(gaps):
    """The gaps, with the names of one package or class in one line."""
    lines, owners = [], {}
    for gap in gaps:
        silent = re.fullmatch(r"silent about (System\..*\.|(?:.*?[.:] )|(?:.*?\.)|)(\S+|openssl .*)", gap)
        untried = re.fullmatch(r"couldn't try (.*?): (.*)", gap)
        if silent:
            owners.setdefault(("silent about", silent[1], ""), []).append(silent[2])
        elif untried:
            owners.setdefault(("couldn't try", "", f", because: {shown(untried[2])}"), []).append(untried[1])
        else:
            lines.append(f"- {shown(gap)}\n")
    for (what, owner, why), names in owners.items():
        about = f"`{shown(owner)}`: " if owner else ""
        lines.append(f"- {what} {about}{some(names)}{why}\n")
    return lines


def text(libraries, results):
    out = ["""# What is watched

`watch/watch.py` writes this file. For each of these releases it asked the library itself
for every name that it has, and looked at what its TLS really offers. Then it held that
against what `oyzu-cbom` says. A release only counts as **checked** when nothing is open.

- **Named**: the program says which algorithm it is.
- **Said**: the program says that it doesn't know what this does.
- **Open**: the program says nothing, says something wrong, or it couldn't be tried. Most of
  these are no mistakes: reading the date of a certificate has no algorithm. They stay
  open until someone writes that down in `watch/decided.toml`, or for Go,
  Java, .NET and Node.js in `knowledge/`.

| Library | Release | Names | Named | Said | Open | Checked |
| --- | --- | --- | --- | --- | --- | --- |
"""]
    for one in results:
        answers = list(one["names"].values())
        said, silent = answers.count("said"), answers.count("silent")
        named = len(answers) - said - silent
        checked = "no" if one["gaps"] else "yes"
        title = libraries[one["library"]]["title"]
        out.append(f"| {title} | {one['version']} | {len(answers)} | {named} | {said} | {len(one['gaps'])} | {checked} |\n")
    out.append("\nThey were all measured on Linux for x86-64, with nothing set but what is named here.\n")
    for one, older in zip(results, [*results[1:], None]):
        out.append(f"\n## {libraries[one['library']]['title']} {one['version']}\n\n")
        if one["since"]:
            out.append(f"New since {one['since']}: {some(one['new']) or 'nothing'}.\n\n")
        elif older and older["library"] == one["library"]:
            new, gone = sorted(set(one["names"]) - set(older["names"])), sorted(set(older["names"]) - set(one["names"]))
            out.append(f"New since {older['version']}: {some(new) or 'nothing'}. No longer there: {some(gone) or 'nothing'}.\n\n")
        out.extend(offers(one))
        if one["settings"]:
            out.append(f"\nSettings that were tried: {some(one['settings'])}.\n")
        if one["gaps"]:
            out.append(f"\n<details><summary>{len(one['gaps'])} open</summary>\n\n")
            out.extend(together(one["gaps"]))
            out.append("\n</details>\n")
    return "".join(out)


def offers(one):
    if not one["offers"]:
        return ["What TLS offers was not measured: on Linux it is up to the OpenSSL of the machine.\n"]
    out = ["| With this set | TLS offers | Our program says |\n| --- | --- | --- |\n"]
    for setting, offer in one["offers"].items():
        ours = offer["reader"]
        if ours is None:
            ours = "nothing"
        elif set(ours) == set(offer["groups"]):
            ours = "the same"
        else:
            ours = ", ".join(ours)
        out.append(f"| {shown(setting)} | {', '.join(offer['groups'])} | {ours} |\n")
    return out
