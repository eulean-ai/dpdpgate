import { scan, tokenise } from "./detect.js";

const $ = (id) => document.getElementById(id);
const input = $("prompt"), sent = $("sent"), back = $("back"), found = $("found");

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = text;
  return n;
}

let seen = new Set();

function render() {
  const text = input.value.slice(0, 4000);
  const findings = scan(text);
  const { parts, vault } = tokenise(text, findings);
  sent.replaceChildren(); back.replaceChildren(); found.replaceChildren();
  sent.classList.remove("blocked"); back.classList.remove("blocked");

  for (const f of findings) {
    const tr = document.createElement("tr");
    tr.append(el("td", "", f.value), el("td", "", f.category),
      el("td", f.action === "block" ? "act-block" : "",
        f.action === "block" ? "Block request" : "Placeholder " + parts.find((p) => p.start === f.start).token));
    found.append(tr);
  }
  if (!findings.length) {
    const tr = document.createElement("tr");
    const td = el("td", "", "Nothing found. The prompt would go through unchanged.");
    td.colSpan = 3; tr.append(td); found.append(tr);
  }

  const secret = findings.find((f) => f.action === "block");
  if (secret) {
    for (const node of [sent, back]) node.classList.add("blocked");
    sent.append(el("strong", "", "Nothing. The request was blocked."),
      document.createTextNode("A credential in a prompt leaks to the provider and its logs."));
    back.append(el("strong", "", "403: blocked by policy secrets.api_key"),
      document.createTextNode("The error names the rule and where it was found, never the value."));
    return;
  }

  const fresh = new Set();
  for (const p of parts) {
    if (!p.token) { sent.append(document.createTextNode(p.text)); continue; }
    const t = el("span", "tok", p.token);
    if (!seen.has(p.token + p.value)) t.classList.add("swap");
    fresh.add(p.token + p.value);
    sent.append(t);
  }
  seen = fresh;

  // An example reply that uses the placeholders, the way a model would.
  if (vault.length) {
    back.append(document.createTextNode("Done. I've updated the record for "));
    vault.forEach((v, i) => {
      back.append(el("span", "val", v.value));
      back.append(document.createTextNode(i < vault.length - 2 ? ", " : i === vault.length - 2 ? " and " : "."));
    });
  } else {
    back.append(document.createTextNode("The model's reply, unchanged."));
  }
}

let pending = 0;
input.addEventListener("input", () => { cancelAnimationFrame(pending); pending = requestAnimationFrame(render); });
render();
