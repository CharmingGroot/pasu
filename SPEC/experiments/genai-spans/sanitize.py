"""Remove content from an export before it is kept as a fixture.

Usage: sanitize.py <export> <fixture>

Attribute names and structure stay. The values of attributes that carry
messages, instructions, tool arguments or tool results are replaced, and so
is the instance identifier the SDK generates per process.
"""
import json
import sys

CONTENT = {
    "gen_ai.input.messages",
    "gen_ai.output.messages",
    "gen_ai.system_instructions",
    "gen_ai.tool.call.arguments",
    "gen_ai.tool.call.result",
    "gen_ai.agent.description",
    "service.instance.id",
}
REMOVED = {"stringValue": "<removed>"}


def clean(attributes):
    for attribute in attributes:
        if attribute["key"] in CONTENT:
            attribute["value"] = dict(REMOVED)


def main(source, target):
    with open(source, encoding="utf-8") as file:
        export = json.load(file)
    for resource in export["resourceSpans"]:
        clean(resource["resource"]["attributes"])
        for scope in resource["scopeSpans"]:
            for span in scope["spans"]:
                clean(span["attributes"])
    with open(target, "w", encoding="utf-8") as file:
        json.dump(export, file, indent=1, sort_keys=True)
        file.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
