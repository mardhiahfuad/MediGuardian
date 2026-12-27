/*
  MediGuardian: screens, buttons, attacks and the simulated server.
  The cryptography functions are in crypto.js.
*/
"use strict";

const DOCTOR = "Dr. Aina Yusof";
const PHARMACY = "Farmasi Contoh";
const DAY = 24 * 60 * 60 * 1000;
const CHECK_DELAY = 900; // milliseconds between checks

const CHECKS = [
  "Prescription is active",
  "AES key unlocked",
  "Data not altered",
  "Doctor's certificate is genuine",
  "Doctor's signature matches",
  "Not expired",
  "Patient's IC matches"
];

let keys = null;       // every key pair and certificate
let step = 0;          // current step: 0 keys, 1 clinic, 2 patient, 3 pharmacy
let reached = 0;       // furthest step opened so far
let record = null;     // the prescription on the simulated server
let written = null;    // what the doctor typed
let events = [];       // what the side panel shows
let run = 0;           // stops an old animation when the screen changes
let form = { patient: "Aiman Rosli", ic: "990230-14-0000", medicine: "Amoxicillin 500 mg",
  instructions: "1 capsule, 3 times a day", quantity: 21, days: 7 };

const $ = id => document.getElementById(id);
const wait = ms => new Promise(done => setTimeout(done, ms));
const escapeHtml = text => String(text).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const shorten = text => text.length > 120 ? text.slice(0, 110) + "…" : text;
const showDate = time => new Date(time).toLocaleDateString("en-MY", { day: "numeric", month: "long", year: "numeric" });
const KEY_ICON = '<svg viewBox="0 0 60 30" aria-hidden="true"><circle cx="13" cy="15" r="9"/><path d="M22 15h33M46 15v8M55 15v8"/></svg>';

// ---------- System actions ----------

async function generateAllKeys() {
  const [authority, doctor, attacker, pharmacy, otherPharmacy] = await Promise.all([
    generateSigningKeys(), generateSigningKeys(), generateSigningKeys(),
    generateLockingKeys(), generateLockingKeys()
  ]);
  keys = { authority, doctor, attacker, pharmacy, otherPharmacy };
  keys.doctorCertificate = await issueCertificate(DOCTOR, "Doctor", doctor.publicKey, authority.privateKey);
  keys.pharmacyCertificate = await issueCertificate(PHARMACY, "Pharmacy", pharmacy.publicKey, authority.privateKey);
  // The attacker has no access to the authority, so they sign their own certificate
  keys.fakeCertificate = await issueCertificate(DOCTOR, "Doctor", attacker.publicKey, attacker.privateKey);
}

// Encrypt a package for the pharmacy and lock the AES key
async function sealPackage(contents, id) {
  if (!await verifyCertificate(keys.pharmacyCertificate, keys.authority.publicKey)) throw Error("Pharmacy certificate is not genuine");
  const pharmacyPublicKey = await publicKeyFrom(keys.pharmacyCertificate, "RSA-OAEP", "encrypt");
  const aesKey = await generateAesKey();
  const { iv, encrypted } = await encryptPrescription(JSON.stringify(contents), aesKey, id);
  return { iv: toBase64(iv), data: toBase64(encrypted), lockedKey: toBase64(await lockAesKey(aesKey, pharmacyPublicKey)) };
}

// Doctor: sign, encrypt, lock the key, then store on the server
async function createPrescription(details, signer = keys.doctor, certificate = keys.doctorCertificate) {
  const id = createPrescriptionId();
  const { days, ...medical } = details;
  const prescription = JSON.stringify({ id, ...medical, doctor: DOCTOR, pharmacy: PHARMACY,
    issued: Date.now(), expires: Date.now() + days * DAY });
  const hash = toBase64(await hashPrescription(prescription));
  const signature = toBase64(await signPrescription(prescription, signer.privateKey));
  const sealed = await sealPackage({ prescription, signature, certificate }, id);
  return { record: { id, status: "ACTIVE", ...sealed }, hash, signature, prescription };
}

// Pharmacy: run the checks in order and stop at the first failure
async function checkPrescription(rec, options = {}) {
  const { privateKey = keys.pharmacy.privateKey, ic, time = Date.now(), skipSignature = false } = options;
  const log = [];
  const fail = (at, title, reason, fn) => {
    log.push({ title, text: reason, code: fn, bad: true });
    return { failedAt: at, title, reason, log };
  };

  if (rec.status !== "ACTIVE") return fail(0, "Already used", "The medicine for this QR was already given.");

  let aesKey;
  try { aesKey = await unlockAesKey(fromBase64(rec.lockedKey), privateKey); }
  catch { return fail(1, "Wrong pharmacy key", "The AES key was locked for a different pharmacy.", unlockAesKey); }
  log.push({ title: "AES key unlocked", text: "The pharmacy's private key opens the locked AES key.", code: unlockAesKey });

  let contents;
  try { contents = JSON.parse(await decryptPrescription(fromBase64(rec.data), fromBase64(rec.iv), aesKey, rec.id)); }
  catch { return fail(2, "Data was altered", "AES-GCM noticed the change and refused to decrypt.", decryptPrescription); }
  log.push({ title: "Prescription decrypted", text: "AES-GCM decrypts the data and confirms it was not altered.", output: contents.prescription, code: decryptPrescription });

  const { prescription, signature, certificate } = contents;
  const owner = JSON.parse(certificate.details);
  if (!await verifyCertificate(certificate, keys.authority.publicKey) || owner.role !== "Doctor")
    return fail(3, "Fake certificate", "The authority never signed this certificate.", verifyCertificate);
  log.push({ title: "Certificate verified", text: `The authority confirms this public key belongs to ${owner.name}.`, code: verifyCertificate });

  const details = JSON.parse(prescription);
  const doctorPublicKey = await publicKeyFrom(certificate, "RSA-PSS", "verify");
  const matches = await verifySignature(prescription, fromBase64(signature), doctorPublicKey) && details.id === rec.id;
  if (skipSignature) log.push({ title: "Signature check skipped", text: "This check was turned off on purpose. The change was not detected.", bad: true });
  else if (!matches) return fail(4, "Signature does not match", "The prescription changed after the doctor signed it.", verifySignature);
  else log.push({ title: "Signature verified", text: "The doctor's public key confirms that nothing changed after signing.", output: signature, code: verifySignature });

  if (time > details.expires) return fail(5, "Expired", `It expired on ${showDate(details.expires)}. The date is signed, so nobody can extend it.`);
  if (ic.replace(/\D/g, "") !== details.ic.replace(/\D/g, "")) return fail(6, "Wrong person", "The IC does not belong to this patient.");
  return { failedAt: -1, details, log };
}

// ---------- Side panel ----------

function openPanel(title) {
  $("panelTitle").textContent = title;
  // The code shown is read from the real function in crypto.js
  $("panelBody").innerHTML = events.map(e => `<section class="item">
    <h3${e.bad ? ' class="error"' : ""}>${escapeHtml(e.title)}</h3><p>${escapeHtml(e.text)}</p>
    ${e.output ? `<code class="out">${escapeHtml(e.code === decryptPrescription ? e.output : shorten(e.output))}</code>` : ""}
    ${e.code ? `<details><summary>View code</summary><pre tabindex="0">${escapeHtml(e.code.toString())}</pre></details>` : ""}
  </section>`).join("");
  $("panel").showModal();
  $("panel").scrollTop = 0;
}
$("panelClose").onclick = () => $("panel").close();
$("panel").onclick = e => { if (e.target === $("panel")) $("panel").close(); };

// ---------- Shared pieces of screen ----------

function show(html, attacker = false) {
  run++;
  document.body.classList.toggle("attacker", attacker);
  $("screen").innerHTML = html;
  scrollTo(0, 0);
}

// Connect a button. It is disabled while its work is running.
function on(id, action) {
  $(id).onclick = async () => {
    const button = $(id);
    button.disabled = true;
    try { await action(); }
    catch (error) { console.error(error); alertOnPage("Something went wrong: " + error.message); }
    if (button.isConnected) button.disabled = false;
  };
}
function alertOnPage(message) {
  $("screen").insertAdjacentHTML("beforeend", `<p class="error" role="alert">${escapeHtml(message)}</p>`);
}

function slip(title, rows) {
  return `<div class="card slip"><h3>${title}</h3><dl>${rows.map(([name, value, changed]) =>
    `<dt>${name}</dt><dd>${changed ? `<span class="changed">${escapeHtml(value)}</span>` : escapeHtml(value)}</dd>`).join("")}</dl></div>`;
}

function qrSvg(text) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}

const checkList = () => `<ol class="checks" id="checks">${CHECKS.map((c, i) => `<li><i>${i + 1}</i>${c}</li>`).join("")}</ol>`;
const resultBox = text => `<div class="result" id="result" aria-live="polite"><strong>Waiting</strong><p>${text}</p></div>`;

// Do the real checks, then reveal the results one by one
async function animateChecks(rec, options) {
  const mine = ++run;
  const outcome = await checkPrescription(rec, options);
  if (mine !== run) return null;
  events = outcome.log;
  const rows = [...$("checks").children];
  rows.forEach((row, i) => { row.className = ""; row.innerHTML = `<i>${i + 1}</i>${CHECKS[i]}`; });
  $("result").className = "result";
  $("result").innerHTML = "<strong>Checking</strong><p>Please wait.</p>";
  for (let i = 0; i < rows.length; i++) {
    rows[i].className = "doing";
    rows[i].firstChild.textContent = "";
    await wait(CHECK_DELAY);
    if (mine !== run) return null;
    if (i === outcome.failedAt) {
      rows[i].className = "bad";
      rows[i].innerHTML = `<i>✕</i>${escapeHtml(outcome.title)}`;
      $("result").className = "result bad";
      $("result").innerHTML = `<strong>Rejected</strong><p>${escapeHtml(outcome.reason)}</p>`;
      return outcome;
    }
    const skipped = i === 4 && options.skipSignature;
    rows[i].className = skipped ? "off" : "ok";
    rows[i].innerHTML = skipped ? "<i>–</i>Signature check is OFF" : `<i>✓</i>${CHECKS[i]}`;
  }
  const d = outcome.details;
  $("result").className = "result ok";
  $("result").innerHTML = `<strong>Accepted</strong><p><b>${escapeHtml(d.medicine)}, quantity ${d.quantity}</b><br>${escapeHtml(d.instructions)}<br>For ${escapeHtml(d.patient)}</p>`;
  return outcome;
}

// ---------- Demo: four steps ----------

const STEPS = ["Keys", "Clinic", "Patient", "Pharmacy"];

function drawSteps() {
  $("steps").innerHTML = STEPS.map((name, i) => {
    const finished = i < reached || (i === 3 && record?.status === "DISPENSED");
    return `<li class="${finished && i !== step ? "done" : ""} ${i === step ? "now" : ""} ${i <= reached ? "reached" : ""}">
      <button data-step="${i}" ${i > reached ? "disabled" : ""} ${i === step ? 'aria-current="step"' : ""}><i>${finished && i !== step ? "✓" : i + 1}</i>${name}</button></li>`;
  }).join("");
}
$("steps").onclick = e => { const b = e.target.closest("button"); if (b) goTo(+b.dataset.step); };

function goTo(number) {
  step = number;
  reached = Math.max(reached, number);
  $("steps").hidden = false;
  $("steps").style.display = "";
  [keysScreen, clinicScreen, patientScreen, pharmacyScreen][number]();
  drawSteps();
}

function keysScreen() {
  const owner = (name, publicUse, privateUse, certificate) => `<div class="card ${keys ? "ready" : ""}"><h3>${name}</h3>
    <div class="key">${KEY_ICON}<div><b>Public key</b><span>${keys ? publicUse : "Not created yet"}</span></div></div>
    <div class="key secret">${KEY_ICON}<div><b>Private key</b><span>${keys ? privateUse : "Not created yet"}</span></div></div>
    <p class="cert">${keys ? certificate : "–"}</p></div>`;
  show(`<h1>Key Generation</h1>
    <p class="lead">The public key is shared. The private key is kept secret by its owner.</p>
    <div class="trio">
      ${owner("Certificate authority", "Checks certificates", "Signs certificates", "Trusted by everyone")}
      ${owner("Doctor", "Checks the signature", "Signs prescriptions", "✓ Certified")}
      ${owner("Pharmacy", "Locks the AES key", "Unlocks the AES key", "✓ Certified")}
    </div>
    <div class="actions">${keys ? '<button id="next">Go to clinic</button><button class="plain" id="info">View details</button><button class="plain" id="make">Generate again</button>' : '<button id="make">Generate keys</button>'}</div>`);
  on("make", async () => {
    const mine = run;
    $("make").textContent = "Generating…";
    await generateAllKeys();
    record = null; reached = 0;
    if (mine === run) goTo(0);
  });
  if (!keys) return;
  on("next", () => goTo(1));
  on("info", async () => {
    const part = certificate => JSON.parse(certificate.details).publicKey.slice(48);
    events = [
      { title: "Signing keys created", text: "The authority and the doctor each get an RSA-3072 key pair. This is part of the doctor's public key.", output: part(keys.doctorCertificate), code: generateSigningKeys },
      { title: "Locking keys created", text: "The pharmacy gets an RSA-3072 key pair for protecting AES keys. This is part of its public key.", output: part(keys.pharmacyCertificate), code: generateLockingKeys },
      { title: "Certificates signed", text: "The authority signs each name together with its public key, so nobody can pretend to be the owner. This is its signature for the doctor.", output: keys.doctorCertificate.signature, code: issueCertificate }
    ];
    openPanel("Key generation details");
  });
}

function readForm() {
  const value = id => $(id).value.trim();
  const data = { patient: value("patient"), ic: value("ic"), medicine: value("medicine"), instructions: value("instructions"), quantity: +value("quantity"), days: +value("days") };
  let error = "";
  if (!data.patient || !data.ic || !data.medicine || !data.instructions) error = "Fill in every field first.";
  else if (!Number.isInteger(data.quantity) || data.quantity < 1 || data.quantity > 999) error = "Quantity must be a whole number from 1 to 999.";
  else if (!Number.isInteger(data.days) || data.days < 1 || data.days > 90) error = "Valid days must be a whole number from 1 to 90.";
  $("error").textContent = error;
  return error ? null : data;
}

function clinicScreen() {
  if (record) {
    show(`<h1>Prescription Issued</h1><p class="lead">The prescription has been signed and encrypted. The server cannot read it.</p>
      <div class="pair">${slip("Original prescription", prescriptionRows(written))}
      <div class="card slip"><h3>Stored on the server</h3><code>${escapeHtml(record.data.slice(0, 330))}…</code></div></div>
      <div class="actions"><button id="next">Give QR to patient</button><button class="plain" id="info">View details</button><button class="plain" id="again">Write a new one</button></div>`);
    on("next", () => goTo(2));
    on("info", () => { events = record.events; openPanel("Signing and encryption details"); });
    on("again", () => { record = null; reached = 1; goTo(1); });
    return;
  }
  const field = (id, label, extra = "") => `<label class="${extra.includes("number") ? "" : "wide"}">${label}<input id="${id}" value="${escapeHtml(form[id])}" autocomplete="off" ${extra || 'maxlength="60"'}></label>`;
  show(`<div class="split"><div><h1>New Prescription</h1><p class="lead">Klinik Contoh<br>Doctor: ${DOCTOR}<br>Pharmacy: ${PHARMACY}</p></div>
    <form class="card" id="form" novalidate><div class="fields">${field("patient", "Patient")}${field("ic", "IC number")}${field("medicine", "Medicine")}${field("instructions", "Instructions")}
    ${field("quantity", "Quantity", 'type="number" min="1" max="999"')}${field("days", "Valid for (days)", 'type="number" min="1" max="90"')}</div>
    <p class="error" id="error" aria-live="polite"></p><div class="actions" style="margin-top:20px"><button id="sign" type="submit">Sign and encrypt</button></div></form></div>`);
  $("form").oninput = () => { for (const id in form) form[id] = $(id).value; $("error").textContent = ""; };
  $("form").onsubmit = async e => {
    e.preventDefault();
    const data = readForm();
    if (!data || $("sign").disabled) return;
    $("sign").disabled = true;
    const mine = run;
    try {
      const made = await createPrescription(data);
      if (mine !== run) return;
      written = data;
      record = made.record;
      record.events = [
        { title: "1. Fingerprint", text: "SHA-256 turns the prescription into a short, unique fingerprint.", output: made.hash, code: hashPrescription },
        { title: "2. Signature", text: "The doctor's private key signs it. Only the doctor can make this signature.", output: made.signature, code: signPrescription },
        { title: "3. Encryption", text: "A new AES key scrambles the prescription and the signature.", output: record.data, code: encryptPrescription },
        { title: "4. Locked key", text: "The pharmacy's public key locks the AES key. Only that pharmacy can unlock it.", output: record.lockedKey, code: lockAesKey }
      ];
      goTo(1);
    } catch (error) { console.error(error); $("sign").disabled = false; $("error").textContent = "Something went wrong: " + error.message; }
  };
}

function prescriptionRows(d, original) {
  return [["Patient", d.patient], ["Medicine", d.medicine], ["Instructions", d.instructions], ["Quantity", d.quantity, original && original.quantity !== d.quantity]];
}

function patientScreen() {
  show(`<div class="split" style="align-items:center"><div class="qr">${qrSvg(record.id)}</div>
    <div><h1>Patient QR Code</h1><p class="lead">The QR code contains the prescription ID only. It does not contain the patient's name, IC or medicine.</p>
    <p style="margin-top:18px"><code>${record.id}</code></p>
    <div class="actions"><button id="next">Go to pharmacy</button><button class="plain" id="info">View details</button></div></div></div>`);
  on("next", () => goTo(3));
  on("info", () => {
    events = [{ title: "Random ID created", text: "The ID is 128 random bits, so it cannot realistically be guessed. The pharmacy uses it to find the encrypted prescription.", output: record.id, code: createPrescriptionId }];
    openPanel("QR code details");
  });
}

function pharmacyScreen() {
  show(`<h1>Pharmacy Verification</h1><div class="split" style="margin-top:26px"><div>${checkList()}</div>
    <div><label>IC shown at the counter<input id="counterIc" value="${escapeHtml(written.ic)}" maxlength="20" autocomplete="off"></label>
    <div style="margin-top:18px">${resultBox("Scan the patient's QR to begin.")}</div>
    <div class="actions"><button id="scan">Scan QR</button><button id="give" hidden>Give medicine</button><button class="plain" id="info" hidden>View details</button></div></div></div>`);
  on("scan", async () => {
    $("give").hidden = $("info").hidden = true;
    $("counterIc").disabled = true;
    const outcome = await animateChecks(record, { ic: $("counterIc").value });
    if (!outcome) return;
    $("counterIc").disabled = false;
    $("info").hidden = false;
    $("scan").textContent = "Scan again";
    $("give").hidden = outcome.failedAt !== -1;
    $("scan").classList.toggle("plain", outcome.failedAt === -1);
  });
  $("counterIc").oninput = () => { $("give").hidden = true; };
  on("give", () => {
    if (record.status !== "ACTIVE") return;
    record.status = "DISPENSED"; // the one-time rule
    $("give").hidden = true;
    $("result").innerHTML = "<strong>Medicine given</strong><p>This QR is now used up. Scan it again to see.</p>";
    $("scan").textContent = "Scan the same QR again";
    $("scan").classList.remove("plain");
    drawSteps();
  });
  on("info", () => openPanel("Verification details"));
}

// ---------- Attacks ----------

const ATTACKS = [
  { name: "Change the quantity", text: "Pharmacy staff edits the prescription", start: attackQuantity },
  { name: "Fake doctor", text: "Attacker signs using their own key", start: attackFakeDoctor },
  { name: "Hack the server", text: "Attacker changes the stored data", start: attackServer },
  { name: "Use the QR twice", text: "Same QR code after collection", start: attackReuse },
  { name: "Wrong pharmacy", text: "A different pharmacy opens it", start: () => quickAttack("Wrong Pharmacy", "A different pharmacy tries to open it with its own private key.", { privateKey: keys.otherPharmacy.privateKey }) },
  { name: "Old QR", text: "QR code used after the expiry date", start: () => quickAttack("Old QR", "The date is set to one day after the expiry date.", { late: true }) },
  { name: "Stolen screenshot", text: "QR code used by another person", start: () => quickAttack("Stolen Screenshot", "The QR code is genuine, but the IC belongs to another person.", { ic: "880231-10-0000" }) }
];
const SAMPLE = { patient: "Aiman Rosli", ic: "990230-14-0000", medicine: "Amoxicillin 500 mg", instructions: "1 capsule, 3 times a day", quantity: 21, days: 7 };

function attackMenu() {
  $("steps").style.display = "none";
  const button = (a, i) => `<button data-attack="${i}">${a.name}<span>${a.text}</span></button>`;
  show(`<h1>Attack Demo</h1><p class="lead">Each attack uses a new sample prescription for 21 capsules.</p>
    <div class="menu">${ATTACKS.slice(0, 4).map(button).join("")}</div>
    <details class="more"><summary>More attacks</summary><div class="menu">${ATTACKS.slice(4).map((a, i) => button(a, i + 4)).join("")}</div></details>`);
  document.querySelectorAll("[data-attack]").forEach(b => b.onclick = async () => {
    document.querySelectorAll("[data-attack]").forEach(x => x.disabled = true);
    const mine = run;
    try {
      if (!keys) await generateAllKeys();
      if (mine === run) await ATTACKS[+b.dataset.attack].start();
    } catch (error) { console.error(error); alertOnPage("Something went wrong: " + error.message); }
  });
}

// Scene 1: the attacker's screen
const attackerScreen = (title, text, body) => show(`<span class="side">Attacker view</span><h1>${title}</h1><p class="lead">${text}</p>${body}`, true);

// Scene 2: before and after
function changeScreen(title, before, after, next) {
  show(`<span class="side">Attacker view</span><h1>${title}</h1><div class="pair">${before}${after}</div>
    <div class="actions"><button id="send">Send to pharmacy</button></div>`, true);
  on("send", next);
}

// Scene 3: back at the pharmacy
async function judgeScreen(title, text, rec, options = {}, compareSignature = false) {
  show(`<h1>${title}</h1><p class="lead">${text}</p><div class="split" style="margin-top:26px"><div>${checkList()}</div>
    <div>${resultBox("The checks are starting.")}<div class="actions" id="after" hidden>
    ${compareSignature ? '<button id="compare">Test without signature check</button>' : ""}
    <button class="plain" id="info">View details</button><button class="plain" id="back">Back to attacks</button></div></div></div>`);
  on("info", () => openPanel("Verification details"));
  on("back", attackMenu);
  let signatureOff = false;
  const judge = async () => {
    $("after").hidden = true;
    const outcome = await animateChecks(rec, { ic: SAMPLE.ic, ...options, skipSignature: signatureOff });
    if (!outcome) return;
    $("after").hidden = false;
    if (signatureOff) {
      $("result").className = "result bad";
      $("result").innerHTML = `<strong>Accepted without signature check</strong><p><b>The attacker gets ${outcome.details.quantity} capsules.</b><br>The change was not detected.</p>`;
    }
  };
  if (compareSignature) on("compare", async () => {
    signatureOff = !signatureOff;
    $("compare").textContent = signatureOff ? "Test with signature check" : "Test without signature check";
    await judge();
  });
  await judge();
}

async function attackQuantity() {
  const { record: rec } = await createPrescription(SAMPLE);
  attackerScreen("Change the Quantity", "The attacker is a pharmacy staff member who can open the prescription, edit it and encrypt it again.",
    `<form id="evil" class="card" style="max-width:460px;margin-top:26px" novalidate><p style="margin-bottom:14px">${SAMPLE.medicine}<br><b>Original quantity: ${SAMPLE.quantity}</b></p>
    <label>New quantity<input id="newQuantity" type="number" min="1" max="9999" value="210"></label><p class="error" id="error" aria-live="polite"></p>
    <div class="actions" style="margin-top:18px"><button id="change" type="submit">Change quantity</button></div></form>`);
  $("evil").onsubmit = async e => {
    e.preventDefault();
    const quantity = +$("newQuantity").value;
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 9999) { $("error").textContent = "Type a whole number from 1 to 9999."; return; }
    $("change").disabled = true;
    // The insider really decrypts, edits and encrypts again
    const aesKey = await unlockAesKey(fromBase64(rec.lockedKey), keys.pharmacy.privateKey);
    const contents = JSON.parse(await decryptPrescription(fromBase64(rec.data), fromBase64(rec.iv), aesKey, rec.id));
    const edited = { ...JSON.parse(contents.prescription), quantity };
    contents.prescription = JSON.stringify(edited);
    Object.assign(rec, await sealPackage(contents, rec.id));
    const same = quantity === SAMPLE.quantity;
    changeScreen(same ? "No Change Made" : "Prescription Changed", slip("Signed by the doctor", prescriptionRows(SAMPLE)), slip("After the attack", prescriptionRows(edited, SAMPLE)),
      () => judgeScreen("Pharmacy Verification", same ? "The number is the same, so the signature should still match." : `The quantity is now ${quantity}, but the signature is still for ${SAMPLE.quantity}.`, rec, {}, !same));
  };
}

async function attackFakeDoctor() {
  attackerScreen("Fake Doctor", "The attacker created their own keys and a certificate using the doctor's name.",
    `<div class="card" style="max-width:460px;margin-top:26px"><p>Signing as <b>${DOCTOR}</b><br>${SAMPLE.medicine}, quantity ${SAMPLE.quantity}</p>
    <div class="actions" style="margin-top:18px"><button id="fake">Sign with my own key</button></div></div>`);
  on("fake", async () => {
    const { record: rec } = await createPrescription(SAMPLE, keys.attacker, keys.fakeCertificate);
    const part = c => JSON.parse(c.details).publicKey.slice(48, 72) + "…";
    changeScreen("Certificate Comparison",
      slip("Real certificate", [["Name", DOCTOR], ["Public key", part(keys.doctorCertificate)], ["Signed by", "Certificate authority"]]),
      slip("Fake certificate", [["Name", DOCTOR], ["Public key", part(keys.fakeCertificate), true], ["Signed by", "The attacker", true]]),
      () => judgeScreen("Pharmacy Verification", "The name is right, but the authority did not sign the certificate.", rec));
  });
}

async function attackServer() {
  const { record: rec } = await createPrescription(SAMPLE);
  const original = rec.data, shown = 160;
  attackerScreen("Hack the Server", "The attacker can see only encrypted data. Click any character to change it.",
    `<div class="card cipher" style="margin-top:26px">${[...original.slice(0, shown)].map((c, i) => `<button data-at="${i}" tabindex="-1" aria-label="Change character ${i + 1}">${c}</button>`).join("")}</div>
    <div class="actions"><button id="random">Change a random character</button></div>`);
  const change = at => {
    const swapped = original[at] === "A" ? "B" : "A";
    rec.data = original.slice(0, at) + swapped + original.slice(at + 1);
    const from = Math.max(0, at - 30), view = (text, mark) => `<code>${escapeHtml(text.slice(from, at))}<span class="${mark ? "changed" : ""}">${escapeHtml(text[at])}</span>${escapeHtml(text.slice(at + 1, at + 60))}</code>`;
    changeScreen("Stored Data Changed", `<div class="card slip"><h3>Before</h3>${view(original)}</div>`, `<div class="card slip"><h3>After</h3>${view(rec.data, true)}</div>`,
      () => judgeScreen("Pharmacy Verification", "Only one character changed.", rec));
  };
  document.querySelectorAll("[data-at]").forEach(b => b.onclick = () => change(+b.dataset.at));
  on("random", () => change(Math.floor(Math.random() * shown)));
}

async function attackReuse() {
  const { record: rec } = await createPrescription(SAMPLE);
  // The first visit is genuine
  const first = await checkPrescription(rec, { ic: SAMPLE.ic });
  if (first.failedAt === -1) rec.status = "DISPENSED";
  attackerScreen("Use the QR Twice", "The medicine was already collected. The same QR code is used again.",
    `<div style="margin-top:26px;max-width:230px"><div class="qr">${qrSvg(rec.id)}</div></div><div class="actions"><button id="again">Use the QR again</button></div>`);
  on("again", () => changeScreen("Status Comparison",
    slip("First visit", [["QR code", rec.id.slice(0, 15) + "…"], ["Server status", "Active"], ["Result", "Medicine given"]]),
    slip("Second visit", [["QR code", rec.id.slice(0, 15) + "…"], ["Server status", "Dispensed", true], ["Result", "Not checked yet"]]),
    () => judgeScreen("Pharmacy Verification", "The QR and signature are still genuine.", rec)));
}

async function quickAttack(title, text, { late, ...options }) {
  const { record: rec } = await createPrescription(SAMPLE);
  if (late) options.time = Date.now() + (SAMPLE.days + 1) * DAY;
  await judgeScreen(title, text, rec, options);
}

// ---------- Menu ----------

function openPage() {
  const attacks = location.hash === "#attacks";
  $("navDemo").toggleAttribute("aria-current", !attacks);
  $("navAttacks").toggleAttribute("aria-current", attacks);
  if ($("panel").open) $("panel").close();
  if (attacks) attackMenu(); else goTo(step);
}
addEventListener("hashchange", openPage);
// Clicking the menu again returns to the start of that page
$("navAttacks").onclick = () => { if (location.hash === "#attacks") attackMenu(); };

if (globalThis.crypto?.subtle) openPage();
else $("screen").innerHTML = "<h1>This browser cannot run the demo</h1><p class='lead'>Open it with https in the latest Chrome or Edge.</p>";
