import json
import os

from flask import Flask, jsonify

app = Flask(__name__)

# Each attacker action, mapped to a MITRE ATT&CK technique
TECHNIQUES = [
    {"id": "T1087.004", "tactic": "Discovery", "name": "Cloud Account Discovery"},
    {"id": "T1580", "tactic": "Discovery", "name": "Cloud Infrastructure Discovery"},
    {"id": "T1530", "tactic": "Collection", "name": "Data from Cloud Storage"},
    {"id": "T1555.006", "tactic": "Credential Access", "name": "Cloud Secrets Stores"},
]


def get_technique(event):
    if event["action"] == "GetCallerIdentity":
        return "T1087.004"
    if event["action"] == "GET /":
        return "T1580"
    if event["action"] == "GetSecretValue":
        return "T1555.006"
    if "salary bucket" in event["decoys"]:
        return "T1530"
    return "Other"


def load_events():
    if not os.path.exists("events.jsonl"):
        return []
    with open("events.jsonl") as f:
        return [json.loads(line) for line in f if line.strip()]


@app.route("/data")
def data():
    events = load_events()
    alerts = [e for e in events if e["decoys"]]
    rows = []
    for e in alerts:
        rows.append({
            "time": e["time"],
            "key": "..." + e["key_id"][-4:],
            "action": e["action"],
            "decoys": e["decoys"],
            "technique": get_technique(e),
            "status": e.get("status", "allowed"),
        })
    return jsonify(total=len(events), rows=rows, techniques=TECHNIQUES)


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>MirageCloud</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box;margin:0}
body{background:#14110f;color:#f3ebe0;font:15px/1.5 system-ui,sans-serif;padding:32px 20px}
main{max-width:1000px;margin:auto}
header{display:flex;justify-content:space-between;align-items:baseline;gap:16px}
h1{font:600 22px Georgia,serif}
h2{font:600 17px Georgia,serif;margin:36px 0 12px}
.dim{color:#b3a595}
#headline{font:400 44px/1.15 Georgia,serif;margin:36px 0 8px}
.chain{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.card{background:#211c18;border-top:3px solid #5b5047;border-radius:4px;padding:14px}
.card b{display:block;margin:4px 0 12px}
.card small{color:#b3a595}
.allowed{color:#f2b84b}.blocked{color:#5cc49a}
.card.is-allowed{border-color:#f2b84b}.card.is-blocked{border-color:#5cc49a}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 12px 10px 0;border-bottom:1px solid #332c26}
th{color:#b3a595;font-weight:400}
td.mono{font-family:ui-monospace,monospace;font-size:13px}
@media(max-width:700px){.chain{grid-template-columns:1fr 1fr}#headline{font-size:32px}}
</style></head><body><main>
<header><h1>MirageCloud</h1><span class="dim">Simulated AWS lab</span></header>
<p id="headline">Loading</p><p id="summary" class="dim"></p>
<h2>Attack path (MITRE ATT&amp;CK)</h2><div class="chain" id="chain"></div>
<h2>Timeline</h2><div class="scroll"><table>
<thead><tr><th>Time</th><th>Key</th><th>Action</th><th>Decoy touched</th><th>Technique</th><th>Result</th></tr></thead>
<tbody id="rows"></tbody></table></div>
</main><script>
const $ = id => document.getElementById(id);
const label = s => s === "blocked" ? "\\u2713 Blocked" : "\\u26A0 Detected";
function add(parent, tag, text, cls) {
  const el = document.createElement(tag);
  el.textContent = text || "";
  if (cls) el.className = cls;
  parent.appendChild(el);
  return el;
}
async function refresh() {
  const d = await (await fetch("/data")).json();
  const last = d.rows[d.rows.length - 1];
  const blocked = d.rows.filter(r => r.status === "blocked").length;
  $("headline").textContent = !last ? "All quiet. The decoys are waiting."
    : last.status === "blocked" ? "Attacker contained." : "A decoy was touched.";
  $("summary").textContent =
    `${d.total} requests logged, ${d.rows.length} touched a decoy, ${blocked} blocked`;
  $("chain").replaceChildren();
  for (const t of d.techniques) {
    const hits = d.rows.filter(r => r.technique === t.id);
    const now = hits.length ? hits[hits.length - 1].status : "";
    const card = add($("chain"), "div", "", "card" + (now ? " is-" + now : ""));
    add(card, "small", `${t.tactic} \\u00B7 ${t.id}`);
    add(card, "b", t.name);
    add(card, "span", now ? label(now) : "Not seen", now || "dim");
  }
  $("rows").replaceChildren();
  for (const r of d.rows.slice(-30).reverse()) {
    const tr = add($("rows"), "tr");
    add(tr, "td", new Date(r.time).toLocaleTimeString("en-GB"));
    add(tr, "td", r.key, "mono");
    add(tr, "td", r.action, "mono");
    add(tr, "td", r.decoys.join(", "));
    add(tr, "td", r.technique);
    add(tr, "td", label(r.status), r.status);
  }
}
refresh();
setInterval(refresh, 2000);
</script></body></html>"""


@app.route("/")
def home():
    return PAGE


if __name__ == "__main__":
    print("Dashboard is running on port 3000")
    app.run(port=3000)