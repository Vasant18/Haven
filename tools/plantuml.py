"""Renders docs/diagrams/*.puml to SVG through the PlantUML MCP server
(@plantuml/mcp-js: PlantUML compiled to JavaScript, so nothing leaves this machine).

    python3 tools/plantuml.py
"""
import glob, json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
import mcp

root = os.path.join(os.path.dirname(__file__), "..", "docs", "diagrams")
p = mcp.session(["npx", "-y", "@plantuml/mcp-js"])
mcp.init(p)
n = 10
failed = 0
for path in sorted(glob.glob(os.path.join(root, "*.puml"))):
    src = open(path).read()
    n += 1
    mcp.send(p, {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "check_syntax", "arguments": {"source": src}}})
    check = json.loads(mcp.recv(p, n)["result"]["content"][0]["text"])
    n += 1
    mcp.send(p, {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "render_diagram", "arguments": {"source": src}}})
    out = json.loads(mcp.recv(p, n)["result"]["content"][0]["text"])
    name = os.path.basename(path)
    if not check.get("valid") or not out.get("valid"):
        failed += 1
        print("FAIL", name, json.dumps(out)[:400])
        continue
    svg = out.get("svg") or out.get("output") or ""
    open(path[:-5] + ".svg", "w").write(svg)
    print("ok  ", name, out.get("diagramType"), len(svg), "bytes of SVG", out.get("warnings") or "")
p.terminate()
sys.exit(1 if failed else 0)
