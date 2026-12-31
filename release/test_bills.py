"""Check the release SBOMs without building the six programs: python3 release/test_bills.py."""

import json
import unittest
from unittest.mock import patch

import bills


def normal_graph(target):
    """Ask Cargo for each library's direct users, independently of the forward tree."""
    command = ("cargo", "tree", "--locked", "--target", target, "-e", "normal", "--prefix", "none", "-f", "{p}")
    rows = bills.output(*command).splitlines()

    def package(row):
        name, version, *_ = row.split()
        return f"{name}@{version.removeprefix('v')}"

    root = package(rows[0])
    libraries = {package(row) for row in rows[1:]}
    graph = {name: set() for name in libraries | {root}}
    wanted = [arg for name in sorted(libraries) for arg in ("--invert", name)]
    users = bills.output(*command, "--depth", "1", "--no-dedupe", *wanted)
    for group in users.strip().split("\n\n"):
        child, *parents = map(package, group.splitlines())
        for parent in parents:
            graph[parent].add(child)
    return root, graph


class ReleaseBills(unittest.TestCase):
    def test_only_normal_libraries_and_their_actual_dependencies(self):
        for chip in ("x86_64", "aarch64"):
            for system in bills.TARGETS.values():
                target = f"{chip}-{system}"
                root, graph = normal_graph(target)
                bill = bills.sbom("test", "0" * 64, target, "2026-01-01T00:00:00Z")
                app = bill["metadata"]["component"]["bom-ref"]

                def package(ref):
                    return root if ref == app else ref.removeprefix("pkg:cargo/")

                libraries = {package(c["purl"]) for c in bill["components"] if c["purl"].startswith("pkg:cargo/")}
                with self.subTest(target=target, check="libraries"):
                    self.assertEqual(libraries, graph.keys() - {root})
                edges = {
                    (package(row["ref"]), package(child))
                    for row in bill["dependencies"]
                    for child in row["dependsOn"]
                    if child.startswith("pkg:cargo/")
                }
                with self.subTest(target=target, check="dependencies"):
                    self.assertEqual(edges, {(parent, child) for parent in graph for child in graph[parent]})

    def example(self, tree, extra=()):
        # Metadata also lists a dependency between the two versions. Only
        # the edges in the actual tree belong in the bill.
        packages = [
            {"id": "app", "name": "app", "version": "1.0.0"},
            {"id": "one", "name": "shared", "version": "1.0.0"},
            {"id": "two", "name": "shared", "version": "2.0.0"},
            {"id": "lib", "name": "lib", "version": "1.0.0"},
            *extra,
        ]
        edges = {"app": ["one", "lib"], "one": ["two"], "two": [], "lib": ["one", "two"]}
        nodes = [
            {"id": name, "deps": [{"pkg": child, "dep_kinds": [{"kind": None}]} for child in children]}
            for name, children in edges.items()
        ]
        metadata = {"packages": packages, "resolve": {"root": "app", "nodes": nodes}}

        def output(*args):
            return tree if args[:2] == ("cargo", "tree") else json.dumps(metadata)

        with patch.object(bills, "output", output):
            return bills.libraries("x86_64-unknown-linux-musl")[2]

    def test_versions_and_repeated_paths(self):
        graph = self.example(
            f"0 app v1.0.0 ({bills.HERE})\n"
            "1 shared v1.0.0 (proc-macro)\n1 lib v1.0.0\n"
            "2 shared v1.0.0 (proc-macro) (*)\n2 shared v2.0.0"
        )
        expected = {"app": {"one", "lib"}, "one": set(), "two": set(), "lib": {"one", "two"}}
        self.assertEqual({key: set(value) for key, value in graph.items()}, expected)

    def test_incomplete_or_unsupported_tree_cannot_produce_a_bill(self):
        root = f"0 app v1.0.0 ({bills.HERE})\n"
        for tree in (
            "",
            root,
            root + "2 lib v1.0.0",
            root + "1 lib v1.0.0 (*)",
            root + "1 lib v1.0.0\n1 lib v1.0.0 (*)\n2 shared v1.0.0",
            root + "1 unknown v1.0.0",
            root + "1 lib v1.0.0 unexpected",
        ):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                self.example(tree)
        with self.assertRaises(ValueError):
            self.example(root + "1 lib v1.0.0", [{"id": "other", "name": "lib", "version": "1.0.0"}])


if __name__ == "__main__":
    unittest.main()
