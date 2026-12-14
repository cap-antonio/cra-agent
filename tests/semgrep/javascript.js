const cp = require("child_process");
const crypto = require("crypto");
const https = require("https");

function run(user) {
  // ruleid: cra.javascript.eval
  eval(user);
  // ok: cra.javascript.eval
  eval("1 + 1");
  // ruleid: cra.javascript.child-process-exec
  cp.exec("ls " + user);
  // ok: cra.javascript.child-process-exec
  cp.exec("uptime");
  // ok: cra.javascript.child-process-exec
  cp.execFile("ls", [user]);
  // ok: cra.javascript.child-process-exec
  /a+/.exec(user);
}

function tls() {
  // ruleid: cra.javascript.tls-verify-disabled
  https.request({ host: "example.test", rejectUnauthorized: false });
  // ok: cra.javascript.tls-verify-disabled
  https.request({ host: "example.test" });
  // ruleid: cra.javascript.tls-verify-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

function hashes(data) {
  // ruleid: cra.javascript.weak-hash
  crypto.createHash("md5").update(data);
  // ok: cra.javascript.weak-hash
  crypto.createHash("sha256").update(data);
}

function dom(el, user) {
  // ruleid: cra.javascript.inner-html
  el.innerHTML = user;
  // ok: cra.javascript.inner-html
  el.innerHTML = "<b>static</b>";
  // ok: cra.javascript.inner-html
  el.textContent = user;
}
