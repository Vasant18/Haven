"""Draws Haven's architecture diagrams through the Excalidraw MCP server
(excalidraw-mcp), checks them, and writes them as .excalidraw files and SVGs.

The MCP server keeps a scene of elements (rectangles, text, arrows with points).
This script lays the diagrams out, refuses a layout in which an arrow crosses a box,
a label or another arrow or in which text overflows its box, sends the elements to
the server with create_element, reads the scene back with query_elements, and
exports it in Excalidraw's file format (adding what the server does not keep:
rounded corners, rounded bends in arrows, the dark canvas).

    python3 tools/excalidraw.py
"""
import json, math, os, random, sys
sys.path.insert(0, os.path.dirname(__file__))
import mcp

OUT = os.path.join(os.path.dirname(__file__), "..", "docs", "diagrams")

BG = "#1e1e1e"
BOX = "#262626"
TEXT = "#f2f2f2"
MUTED = "#9aa0a6"
INK = "#c9ccd1"
TAGS = {"host": "#e8a23d", "cp": "#4aa3df", "ark": "#5fbf8f", "out": "#b48ad8", "bad": "#e06c6c", "ok": "#5fbf8f"}
CHAR = 0.56  # width of a character, in font sizes, for the estimate


class Scene:
    def __init__(self, name, width, height):
        self.name, self.width, self.height = name, width, height
        self.rects = []   # (id, x, y, w, h, kind, **style)
        self.texts = []   # (x, y, text, size, color, owner)
        self.arrows = []  # (points, color, label, label_xy)
        self.boxes = {}   # id -> (x, y, w, h)

    def frame(self, id, x, y, w, h, tag, color):
        self.rects.append(dict(id=id, x=x, y=y, w=w, h=h, kind="frame", color=color))
        self.texts.append(dict(x=x + 16, y=y + 10, text=tag, size=14, color=color, owner=None))
        self.boxes[id] = (x, y, w, h, "frame")

    def box(self, id, x, y, w, h, title, lines, color):
        self.rects.append(dict(id=id, x=x, y=y, w=w, h=h, kind="box", color=color))
        self.texts.append(dict(x=x + 16, y=y + 12, text=title, size=20, color=TEXT, owner=id))
        for i, ln in enumerate(lines):
            self.texts.append(dict(x=x + 16, y=y + 46 + i * 21, text=ln, size=14, color=MUTED, owner=id))
        self.boxes[id] = (x, y, w, h, "box")

    def arrow(self, points, label=None, label_at=None, color=INK, both=False):
        self.arrows.append(dict(points=points, color=color, label=label, label_at=label_at, both=both))

    # ---- checks
    def text_box(self, t):
        w = max(len(l) for l in t["text"].split("\n")) * t["size"] * CHAR
        h = len(t["text"].split("\n")) * t["size"] * 1.25
        return (t["x"], t["y"], w, h)

    def check(self):
        problems = []
        for t in self.texts:
            if t["owner"]:
                bx, by, bw, bh, _ = self.boxes[t["owner"]]
                x, y, w, h = self.text_box(t)
                if x + w > bx + bw - 12 or y + h > by + bh - 6:
                    problems.append(f"text overflows {t['owner']}: {t['text']!r} ({x + w - (bx + bw):.0f}px over)")
        obstacles = [(k, v[:4]) for k, v in self.boxes.items() if v[4] == "box"]
        labels = []
        for a in self.arrows:
            if a["label"]:
                lw = len(a["label"]) * 13 * CHAR
                x, y = a["label_at"]
                labels.append((a["label"], (x, y, lw, 13 * 1.25)))
        segs = []
        for ai, a in enumerate(self.arrows):
            pts = a["points"]
            for i in range(len(pts) - 1):
                p, q = pts[i], pts[i + 1]
                segs.append((ai, p, q))
                for name, r in obstacles:
                    if seg_hits_rect(p, q, r, shrink=1.5):
                        # the ends touch the boxes they connect: only the end points may sit on an edge
                        if not (touches_edge(p, r) and i == 0) and not (touches_edge(q, r) and i == len(pts) - 2):
                            problems.append(f"arrow {ai} crosses box {name}")
                for lname, r in labels:
                    if seg_hits_rect(p, q, r, shrink=0):
                        problems.append(f"arrow {ai} runs through label {lname!r}")
        for i, (ai, p, q) in enumerate(segs):
            for aj, p2, q2 in segs[i + 1:]:
                if ai != aj and segs_cross(p, q, p2, q2):
                    problems.append(f"arrows {ai} and {aj} cross")
        for i, (n1, r1) in enumerate(labels):
            for n2, r2 in labels[i + 1:]:
                if rects_overlap(r1, r2):
                    problems.append(f"labels {n1!r} and {n2!r} overlap")
            for name, r in obstacles:
                if rects_overlap(r1 if False else r1, r):
                    problems.append(f"label {n1!r} sits on box {name}")
        return problems


def seg_hits_rect(p, q, r, shrink):
    x, y, w, h = r
    x, y, w, h = x + shrink, y + shrink, w - 2 * shrink, h - 2 * shrink
    # Liang-Barsky
    dx, dy = q[0] - p[0], q[1] - p[1]
    t0, t1 = 0.0, 1.0
    for pp, qq in ((-dx, p[0] - x), (dx, x + w - p[0]), (-dy, p[1] - y), (dy, y + h - p[1])):
        if pp == 0:
            if qq < 0:
                return False
        else:
            t = qq / pp
            if pp < 0:
                if t > t1: return False
                t0 = max(t0, t)
            else:
                if t < t0: return False
                t1 = min(t1, t)
    return t0 < t1 or (t0 == t1 and False)


def touches_edge(pt, r):
    x, y, w, h = r
    on_x = abs(pt[0] - x) < 1.5 or abs(pt[0] - (x + w)) < 1.5
    on_y = abs(pt[1] - y) < 1.5 or abs(pt[1] - (y + h)) < 1.5
    inside_x = x - 1.5 <= pt[0] <= x + w + 1.5
    inside_y = y - 1.5 <= pt[1] <= y + h + 1.5
    return (on_x and inside_y) or (on_y and inside_x)


def segs_cross(p, q, r, s):
    def orient(a, b, c):
        v = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
        return 0 if abs(v) < 1e-9 else (1 if v > 0 else -1)
    o1, o2, o3, o4 = orient(p, q, r), orient(p, q, s), orient(r, s, p), orient(r, s, q)
    if o1 != o2 and o3 != o4:
        return True
    return False


def rects_overlap(a, b):
    return not (a[0] + a[2] < b[0] or b[0] + b[2] < a[0] or a[1] + a[3] < b[1] or b[1] + b[3] < a[1])


# ---------------------------------------------------------------- the diagrams

def architecture():
    s = Scene("haven-architecture", 1640, 1240)
    # frames
    s.frame("host", 40, 130, 350, 700, "PROTECTED HOST", TAGS["host"])
    s.frame("cp", 560, 130, 440, 880, "HAVEN CONTROL PLANE", TAGS["cp"])
    s.frame("arkf", 1190, 130, 410, 700, "ARK", TAGS["ark"])
    # host boxes (w=290)
    s.box("snap", 70, 190, 290, 120, "Snapshotter", ["Walks the directory, plants", "canaries, PUTs new chunks", "with a put-only token"], TAGS["host"])
    s.box("room", 70, 430, 290, 120, "Clean room", ["Writes the approved tree,", "reads it back and hashes it,", "runs the host's scanner"], TAGS["host"])
    s.box("target", 70, 670, 290, 120, "Target directory", ["Cut over by two renames:", "the clean room in, the old", "tree kept beside it"], TAGS["host"])
    # control plane boxes (w=380)
    s.box("sched", 590, 190, 380, 120, "Agent API and scheduler", ["Hands out tasks, commits each", "snapshot to ARK itself, serves", "a recovery only its own chunks"], TAGS["cp"])
    s.box("analyzer", 590, 350, 380, 120, "Analyzer", ["Reads ARK, never the host: diffs", "the manifests, samples changed", "chunks, ten rules, its own baseline"], TAGS["cp"])
    s.box("ledger", 590, 510, 380, 120, "Ledger", ["Every snapshot, verdict, plan,", "approval and step, signed,", "chained, in a locked ARK set"], TAGS["cp"])
    s.box("rec", 590, 670, 380, 120, "Planner and recovery", ["Clean point, the plan that keeps", "honest work, approval, the", "verdict on the tree, cutover"], TAGS["cp"])
    s.box("api", 590, 850, 380, 120, "API, web page, haven-mcp", ["For people: operators decide,", "readers read and give an", "account; hosts cannot do either"], TAGS["cp"])
    # ARK box
    s.box("ark", 1220, 190, 350, 600, "ARK", ["Every chunk on three nodes,", "repaired, checked on every read", "", "Catalog kept by Raft", "Compliance locks that only grow", "", "Put-only tokens for agents", "", "Collection of unused chunks"], TAGS["ark"])
    # outside
    s.box("op", 520, 1060, 230, 120, "Operator", ["Plans and approves,", "with the plan's code", "and their own token"], TAGS["out"])
    s.box("inv", 800, 1060, 230, 120, "Investigator", ["A WAYNE agent: reads,", "gives an account,", "decides nothing"], TAGS["out"])
    # arrows: host and control plane
    s.arrow([(590, 230), (360, 230)], "a task, a put-only token", (400, 202))
    s.arrow([(360, 280), (590, 280)], "manifest, report, beats", (400, 252))
    s.arrow([(360, 470), (475, 470), (475, 300), (590, 300)], "the tree's chunks", (400, 478))
    s.arrow([(590, 720), (535, 720), (535, 520), (360, 520)], "write it, cut over", (400, 528))
    s.arrow([(215, 550), (215, 670)], "two renames", (225, 600))
    s.arrow([(215, 190), (215, 70), (1395, 70), (1395, 190)], "PUT new chunks, and nothing else", (700, 44))
    # control plane and ARK
    s.arrow([(970, 250), (1220, 250)], "commit, read chunks", (1012, 222))
    s.arrow([(970, 410), (1220, 410)], "sample changed chunks", (1012, 382))
    s.arrow([(970, 570), (1220, 570)], "locked sets", (1012, 542), both=True)
    s.arrow([(970, 730), (1220, 730)], "lock what is isolated", (1012, 702))
    # within the control plane
    s.arrow([(780, 470), (780, 510)], None, None)
    s.arrow([(780, 670), (780, 630)], None, None)
    s.arrow([(780, 850), (780, 790)], None, None, both=True)
    # people
    s.arrow([(630, 1060), (630, 970)], "decides", (640, 1008))
    s.arrow([(920, 1060), (920, 970)], "reads", (930, 1008))
    return s


def timeline():
    s = Scene("haven-recovery-timeline", 1640, 680)
    s.frame("tl", 40, 130, 1560, 480, "ONE INCIDENT, SNAPSHOT BY SNAPSHOT", TAGS["cp"])
    names = ["01:00", "02:00", "03:00", "04:00", "05:00", "06:00", "07:00", "08:00"]
    kinds = ["ok", "ok", "ok", "ok", "ok", "bad", "bad", "bad"]
    notes = [["clean"], ["clean"], ["clean"], ["clean point", "(a margin early)"], ["clean"], ["onset: canary", "and random files"], ["infected"], ["infected"]]
    x0, step = 80, 190
    for i, (n, k, note) in enumerate(zip(names, kinds, notes)):
        col = TAGS[k]
        lines = note
        s.box(f"s{i}", x0 + i * step, 440, 170, 120, f"S{i + 1}", [n] + lines[:2], col)
    # clean point emphasised by a label under it
    s.box("rec", 80, 190, 1480, 100, "The recovered tree", ["The clean point is the base; every later version whose chunks the evidence vouches for is laid over it, and the attack's are left out"], TAGS["host"])
    # The base is the clean point; honest versions after it, the margin's too, are laid over it.
    s.arrow([(x0 + 3 * step + 85, 440), (x0 + 3 * step + 85, 290)], "base", (x0 + 3 * step + 95, 355))
    s.arrow([(x0 + 4 * step + 85, 440), (x0 + 4 * step + 85, 290)], "overlay", (x0 + 4 * step + 95, 355))
    s.arrow([(x0 + 5 * step + 85, 440), (x0 + 5 * step + 85, 290)], "the attack's left out", (x0 + 5 * step + 95, 355), color=TAGS["bad"])
    s.arrow([(x0 + 6 * step + 85, 440), (x0 + 6 * step + 85, 290)], "honest work kept", (x0 + 6 * step + 95, 355))
    return s


# ---------------------------------------------------------------- export

def rounded(points, r=26):
    """A polyline with its bends rounded: more points, along arcs."""
    out = [points[0]]
    for i in range(1, len(points) - 1):
        a, b, c = points[i - 1], points[i], points[i + 1]
        d1 = (b[0] - a[0], b[1] - a[1]); d2 = (c[0] - b[0], c[1] - b[1])
        l1 = math.hypot(*d1); l2 = math.hypot(*d2)
        rr = min(r, l1 / 2, l2 / 2)
        p1 = (b[0] - d1[0] / l1 * rr, b[1] - d1[1] / l1 * rr)
        p2 = (b[0] + d2[0] / l2 * rr, b[1] + d2[1] / l2 * rr)
        out.append(p1)
        for k in range(1, 6):
            t = k / 6
            out.append(((1 - t) ** 2 * p1[0] + 2 * (1 - t) * t * b[0] + t ** 2 * p2[0],
                        (1 - t) ** 2 * p1[1] + 2 * (1 - t) * t * b[1] + t ** 2 * p2[1]))
        out.append(p2)
    out.append(points[-1])
    return out


def build(scene, server):
    problems = scene.check()
    if problems:
        print("LAYOUT PROBLEMS in", scene.name)
        for p in problems:
            print("  ", p)
        sys.exit(1)
    n = [100]

    def call(name, args):
        n[0] += 1
        mcp.send(server, {"jsonrpc": "2.0", "id": n[0], "method": "tools/call", "params": {"name": name, "arguments": args}})
        r = mcp.recv(server, n[0])["result"]["content"][0]["text"]
        if r.startswith("Error"):
            raise SystemExit(f"{name} {args}: {r}")
        return json.loads(r)

    # a fresh scene: delete what an earlier diagram left
    for e in json.loads(call_text(server, n, "query_elements", {})):
        call("delete_element", {"id": e["id"]})

    ids = {}
    for r in scene.rects:
        tint = r["color"]
        if r["kind"] == "frame":
            e = call("create_element", {"type": "rectangle", "x": r["x"], "y": r["y"], "width": r["w"], "height": r["h"],
                                         "strokeColor": tint, "backgroundColor": tint + "14", "strokeWidth": 1, "opacity": 100})
        else:
            e = call("create_element", {"type": "rectangle", "x": r["x"], "y": r["y"], "width": r["w"], "height": r["h"],
                                         "strokeColor": tint, "backgroundColor": BOX, "strokeWidth": 2})
        ids[r["id"]] = e["id"]
    for t in scene.texts:
        call("create_element", {"type": "text", "x": t["x"], "y": t["y"], "text": t["text"], "fontSize": t["size"], "strokeColor": t["color"], "fontFamily": "2"})
    for a in scene.arrows:
        pts = rounded(a["points"])
        x0, y0 = pts[0]
        rel = [{"x": round(px - x0, 1), "y": round(py - y0, 1)} for px, py in pts]
        w = max(abs(p["x"]) for p in rel) or 1; h = max(abs(p["y"]) for p in rel) or 1
        call("create_element", {"type": "arrow", "x": x0, "y": y0, "width": w, "height": h, "points": rel, "strokeColor": a["color"], "strokeWidth": 2})
        if a["label"]:
            call("create_element", {"type": "text", "x": a["label_at"][0], "y": a["label_at"][1], "text": a["label"], "fontSize": 13, "strokeColor": MUTED, "fontFamily": "2"})
    elements = json.loads(call_text(server, n, "query_elements", {}))
    return elements


def call_text(server, n, name, args):
    n[0] += 1
    mcp.send(server, {"jsonrpc": "2.0", "id": n[0], "method": "tools/call", "params": {"name": name, "arguments": args}})
    return mcp.recv(server, n[0])["result"]["content"][0]["text"]


def to_excalidraw(elements, scene):
    both = [a["both"] for a in scene.arrows]
    arrow_n = 0
    out = []
    rnd = random.Random(7)
    for i, e in enumerate(elements):
        base = dict(id=e["id"], x=e["x"], y=e["y"], angle=0, strokeColor=e.get("strokeColor", "#ffffff"),
                    backgroundColor=e.get("backgroundColor", "transparent"), fillStyle="solid", strokeWidth=e.get("strokeWidth", 1),
                    strokeStyle="solid", roughness=0, opacity=100, groupIds=[], frameId=None, index=f"a{i:04d}", seed=rnd.randint(1, 2 ** 31),
                    version=1, versionNonce=rnd.randint(1, 2 ** 31), isDeleted=False, boundElements=None, updated=1, link=None, locked=False)
        if e["type"] == "rectangle":
            base.update(type="rectangle", width=e["width"], height=e["height"], roundness={"type": 3})
        elif e["type"] == "text":
            lines = e["text"].split("\n")
            fs = e.get("fontSize", 16)
            w = max(len(l) for l in lines) * fs * CHAR
            h = len(lines) * fs * 1.25
            base.update(type="text", width=w, height=h, text=e["text"], originalText=e["text"], fontSize=fs, fontFamily=2, textAlign="left",
                        verticalAlign="top", containerId=None, autoResize=True, lineHeight=1.25, backgroundColor="transparent", strokeWidth=1)
        elif e["type"] == "arrow":
            pts = [[p["x"], p["y"]] for p in e["points"]]
            base.update(type="arrow", width=e["width"], height=e["height"], points=pts, lastCommittedPoint=None, startBinding=None, endBinding=None,
                        startArrowhead="arrow" if both[arrow_n] else None, endArrowhead="arrow", roundness={"type": 2}, backgroundColor="transparent")
            arrow_n += 1
        out.append(base)
    return {"type": "excalidraw", "version": 2, "source": "haven tools/excalidraw.py via excalidraw-mcp",
            "elements": out, "appState": {"viewBackgroundColor": BG, "gridSize": None}, "files": {}}


def to_svg(doc, w, h):
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
             f'<rect width="{w}" height="{h}" fill="{BG}"/>',
             '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="context-stroke"/></marker></defs>']
    for e in doc["elements"]:
        if e["type"] == "rectangle":
            rx = 14
            fill = e["backgroundColor"]
            op = ""
            if len(fill) == 9:  # #rrggbbaa
                op = f' fill-opacity="{int(fill[7:], 16) / 255:.2f}"'
                fill = fill[:7]
            parts.append(f'<rect x="{e["x"]}" y="{e["y"]}" width="{e["width"]}" height="{e["height"]}" rx="{rx}" fill="{fill}"{op} stroke="{e["strokeColor"]}" stroke-width="{e["strokeWidth"]}"/>')
        elif e["type"] == "text":
            for i, line in enumerate(e["text"].split("\n")):
                y = e["y"] + e["fontSize"] * 1.0 + i * e["fontSize"] * 1.25
                esc = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                parts.append(f'<text x="{e["x"]}" y="{y}" font-family="Helvetica, Arial, sans-serif" font-size="{e["fontSize"]}" fill="{e["strokeColor"]}">{esc}</text>')
        elif e["type"] == "arrow":
            pts = [(e["x"] + p[0], e["y"] + p[1]) for p in e["points"]]
            d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
            start = ' marker-start="url(#a)"' if e.get("startArrowhead") else ""
            parts.append(f'<path d="{d}" fill="none" stroke="{e["strokeColor"]}" stroke-width="{e["strokeWidth"]}" stroke-linejoin="round" marker-end="url(#a)"{start}/>')
    parts.append("</svg>")
    return "\n".join(parts)


def main():
    server = mcp.session(["npx", "-y", "excalidraw-mcp@latest"])
    mcp.init(server)
    for scene in (architecture(), timeline()):
        elements = build(scene, server)
        doc = to_excalidraw(elements, scene)
        json.dump(doc, open(os.path.join(OUT, scene.name + ".excalidraw"), "w"), indent=1)
        open(os.path.join(OUT, scene.name + ".svg"), "w").write(to_svg(doc, scene.width, scene.height))
        print("ok  ", scene.name, len(elements), "elements")
    server.terminate()


if __name__ == "__main__":
    main()
