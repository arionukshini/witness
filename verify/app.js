// The page: takes a package, runs the checks, shows what they say.

import { ChainNode } from "./chain.js";
import { verifyPackage } from "./checks.js";
import { PackageError, readPackage } from "./package.js";
import { verifyRedacted } from "./redacted.js";

const $ = (id) => document.getElementById(id);
const MARKS = { ok: "✓", warn: "!", fail: "✕", skip: "–" };
const HASH_LABELS = { here: "computed here", chain: "on the chain", sealed: "when sealed" };

let current = null; // the package on screen
let run = 0; // only the newest run may draw

/** Text only, never HTML: a package can contain anything. */
function element(tag, { text, ...properties } = {}, ...children) {
  const node = Object.assign(document.createElement(tag), properties);
  if (text !== undefined) node.textContent = text;
  node.append(...children.filter(Boolean));
  return node;
}

// --- Input ------------------------------------------------------------------

async function open(file) {
  $("error").hidden = true;
  try {
    current = await readPackage(file.name, new Uint8Array(await file.arrayBuffer()));
  } catch (error) {
    if (!(error instanceof PackageError)) console.error(error);
    current = null;
    $("result").hidden = true;
    $("drop").hidden = false;
    showError(error instanceof PackageError ? error.message : `${file.name} could not be read.`);
    return;
  }
  $("again").hidden = false;
  $("again").textContent = "Verify";
  if (suggestsAnotherNode(current.manifest.chain?.rpcHint)) return;
  await verify();
}

/** A forged package could name a forged node, so a new address needs a click first. */
function suggestsAnotherNode(hint) {
  const field = $("rpc");
  const differs = typeof hint === "string" && /^https?:/.test(hint) && hint !== field.value && !field.dataset.chosen;
  $("node-notice").hidden = !differs;
  if (differs) {
    field.value = hint;
    $("result").hidden = true;
    $("drop").hidden = false;
    $("node-notice").textContent = "This address was suggested by the package. If you trust that node, press Verify. Otherwise enter your own.";
  }
  return differs;
}

async function verify() {
  const mine = ++run;
  const node = new ChainNode($("rpc").value.trim());
  $("again").disabled = true;
  $("node-notice").hidden = true;
  try {
    const result = current.kind === "redacted" ? await verifyRedacted(current, node) : await verifyPackage(current, node);
    if (mine === run) show(result, node);
  } catch (error) {
    console.error(error);
    if (mine === run) showError("This package is damaged in a way that cannot be checked. Do not rely on it.");
  } finally {
    if (mine === run) $("again").disabled = false;
  }
}

function showError(text) {
  $("error").textContent = text;
  $("error").hidden = false;
}

$("file").addEventListener("change", ({ target }) => {
  if (target.files[0]) open(target.files[0]);
  target.value = ""; // so the same file can be chosen again
});
$("node-form").addEventListener("submit", (event) => {
  event.preventDefault();
  $("rpc").dataset.chosen = "yes";
  if (current) verify();
});
$("rpc").addEventListener("input", () => {
  $("rpc").dataset.chosen = "yes";
});
for (const type of ["dragenter", "dragover", "dragleave", "drop"]) {
  window.addEventListener(type, (event) => {
    event.preventDefault();
    document.body.classList.toggle("dragging", type === "dragenter" || type === "dragover");
    if (type === "drop" && event.dataTransfer.files[0]) open(event.dataTransfer.files[0]);
  });
}

// --- Output -----------------------------------------------------------------

function show({ verdict, state, reason, groups, timeline = [], documents = [] }, node) {
  $("drop").hidden = true;
  $("result").hidden = false;
  $("error").hidden = true;
  $("verdict").className = `verdict ${state}`;
  $("verdict-word").textContent = verdict;
  $("verdict-reason").textContent = reason;
  $("calls").textContent = `${node.calls} read-only question${node.calls === 1 ? "" : "s"} asked, and no Witness server`;
  $("again").textContent = "Verify again";
  $("checks").replaceChildren(...groups.map(drawGroup));
  $("timeline").replaceChildren(...timeline.map(drawEvent));
  $("timeline-title").hidden = !timeline.length;
  $("documents").hidden = !documents.length;
  $("documents").replaceChildren(...documents.map(drawDocument));
  $("facts").replaceChildren(...drawFacts());
}

/** A redacted file: proven lines as text, hidden lines as bars of one length, so their length tells nothing. */
function drawDocument({ name, good, problems, lines }) {
  const head = element("p", { className: "document-head", text: good ?? `${name}: ${problems[0]}` });
  if (!lines) {
    return element("article", { className: "document fail" }, head, element("p", { className: "not-shown", text: "The text is not shown, because it is not proven." }));
  }
  const rows = lines.map((line, index) =>
    line.hidden
      ? element("li", { className: "hidden-line", title: `Line ${index + 1} was hidden` }, element("span", { className: "bar", text: "hidden", ariaLabel: "hidden line" }))
      : element("li", { text: line.text }),
  );
  return element("article", { className: "document ok" }, head, element("ol", { className: "lines" }, ...rows));
}

const drawGroup = ({ title, checks }) =>
  element("section", { className: "group" }, element("h3", { text: title }), ...checks.map(drawCheck));

function drawCheck({ state, text, details }) {
  const line = [element("span", { className: "mark", text: MARKS[state], ariaHidden: "true" }), element("span", { text })];
  // When something is wrong, show what is wrong and nothing else
  const shown = state === "fail" ? details.filter((detail) => detail.state === "fail") : details;
  if (!shown.length) return element("div", { className: `check ${state}` }, element("p", { className: "line" }, ...line));
  return element(
    "details",
    { className: `check ${state}`, open: state === "fail" },
    element("summary", {}, ...line),
    element("div", { className: "details" }, ...shown.map(drawDetail)),
  );
}

function drawDetail({ state, text, compare, note }) {
  const hashes = Object.entries(compare ?? {}).flatMap(([name, hash]) => [
    element("dt", { text: HASH_LABELS[name] }),
    element("dd", { text: hash ?? "nothing", className: name }),
  ]);
  return element(
    "div",
    { className: `detail ${state}` },
    element("p", { text }),
    note && element("p", { className: "source", text: note }),
    hashes.length ? element("dl", { className: "hashes" }, ...hashes) : null,
  );
}

function drawEvent(event, index, all) {
  const moved = index > 0 && all[index - 1].holder !== event.holder;
  const date = new Date(event.at);
  const when = Number.isNaN(date.getTime()) ? String(event.at) : `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
  return element(
    "li",
    { className: event.state },
    element("p", { className: "label", text: event.label }),
    element("p", { className: "meta", text: `${event.who} · ${when} · version ${event.version}` }),
    element("p", { className: "summary", text: event.summary }),
    event.files.length ? element("p", { className: "meta", text: `Added ${event.files.join(", ")}` }) : null,
    event.state === "fail" ? element("p", { className: "altered", text: "This record is not the one that was anchored and signed" }) : null,
    index === 0 || moved ? element("p", { className: "holder", text: `Held by ${event.holder}` }) : null,
  );
}

function drawFacts() {
  const { name, sha256, manifest } = current;
  const fact = (label, value, advice, className = "") => [
    element("div", {}, element("dt", { text: label }), element("dd", { text: value, className }), advice && element("dd", { text: advice, className: "advice" })),
  ];
  if (current.kind === "redacted") {
    return [
      ...fact("File", name),
      ...fact("Incident", String(manifest.incidentId)),
      ...fact("Made for", String(manifest.recipient ?? "")),
      ...fact("Why lines are hidden", String(manifest.reason ?? "")),
      ...fact("Line seal TAR id", String(manifest.seal.tarId), "Compare it with the one you were told, by another route than this file.", "hash"),
      ...fact("SHA-256 of this copy", sha256, null, "hash"),
    ];
  }
  return [
    ...fact("File", name),
    ...fact("Incident", manifest.incident.incidentId),
    ...fact("TAR id", manifest.incident.tarId, "Compare it with the one you were told, by another route than this file.", "hash"),
    ...fact("SHA-256 of this package", sha256, null, "hash"),
  ];
}