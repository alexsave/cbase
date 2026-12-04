// passkey.js - the OAuth login page's passkeys (docs/OAUTH.md, "Passkeys"), served at <issuer>/oauth/passkey.js only
// when CBASE_OAUTH_PASSKEYS=1 (oauth_http.c), embedded in the binary (cbase.mk build/gen/passkey_js.c).
//
// The server writes everything a ceremony needs as data- attributes of a form (oauth_pages.c), base64url where it is
// bytes; this script asks the browser for the passkey (navigator.credentials.get or .create), writes what comes back
// into the form's hidden fields as base64url, and submits the same form to the same action. Nothing else goes over the
// wire: no request of its own, no JSON. Every check is the server's (auth/webauthn.c); this file only carries bytes.
//
// A passkey form is written with the `hidden` attribute and shown here, so a browser without scripts, or without
// WebAuthn, shows the password form alone and works as it always did.
(function () {
    "use strict";

    if (!window.PublicKeyCredential || !navigator.credentials) {
        return;
    }

    // base64url (RFC 4648 section 5, no padding) to bytes, and back.
    function fromB64url(s) {
        var b64 = s.replace(/-/g, "+").replace(/_/g, "/");
        while (b64.length % 4) {
            b64 += "=";
        }
        var bin = atob(b64);
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) {
            out[i] = bin.charCodeAt(i);
        }
        return out;
    }

    function toB64url(buf) {
        var bytes = new Uint8Array(buf);
        var bin = "";
        for (var i = 0; i < bytes.length; i++) {
            bin += String.fromCharCode(bytes[i]);
        }
        return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function setField(form, name, value) {
        var input = form.querySelector("input[name=\"" + name + "\"]");
        if (input) {
            input.value = value;
        }
    }

    // Sign in: a discoverable credential (no allow list), user verification required.
    function signIn(form) {
        var d = form.dataset;
        return navigator.credentials.get({
            publicKey: {
                challenge: fromB64url(d.challenge),
                rpId: d.rpId,
                userVerification: "required",
                timeout: 300000
            }
        }).then(function (cred) {
            var r = cred.response;
            setField(form, "passkey_id", toB64url(cred.rawId));
            setField(form, "passkey_client_data", toB64url(r.clientDataJSON));
            setField(form, "passkey_auth_data", toB64url(r.authenticatorData));
            setField(form, "passkey_signature", toB64url(r.signature));
            setField(form, "passkey_user_handle", r.userHandle ? toB64url(r.userHandle) : "");
        });
    }

    // Add a passkey: discoverable, user verification required, attestation "none", only the algorithms the server
    // lists (data-algs, COSE numbers separated by spaces).
    function add(form) {
        var d = form.dataset;
        var params = d.algs.split(" ").map(function (alg) {
            return { type: "public-key", alg: parseInt(alg, 10) };
        });
        return navigator.credentials.create({
            publicKey: {
                challenge: fromB64url(d.challenge),
                rp: { id: d.rpId, name: d.rpId },
                user: { id: fromB64url(d.userId), name: d.userName, displayName: d.userName },
                pubKeyCredParams: params,
                authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
                attestation: "none",
                timeout: 300000
            }
        }).then(function (cred) {
            setField(form, "passkey_client_data", toB64url(cred.response.clientDataJSON));
            setField(form, "passkey_attestation", toB64url(cred.response.attestationObject));
        });
    }

    var forms = document.querySelectorAll("form[data-passkey]");
    Array.prototype.forEach.call(forms, function (form) {
        form.hidden = false;
        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var run = form.dataset.passkey === "create" ? add : signIn;
            // form.submit() sends the form without firing this handler again. A ceremony the person cancelled
            // leaves the page as it is: the password form is still there.
            run(form).then(function () {
                form.submit();
            }, function () {});
        });
    });
}());
